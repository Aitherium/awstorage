"""ontology.py -- Bridge `awstorage` catalogs + semantic triage into NVIDIA Auto-Ontology.

Mirrors read-only snapshots from `awstorage` SQLite databases (`inventory.db`, `catalog.db`,
`files.db`) into a clean PostgreSQL schema (`storage_ontology`) with rich table/column
COMMENT metadata, AND exports a declarative **Apache Ossie YAML** semantic model so
NVIDIA Auto-Ontology (`:3400` / `:3403/mcp`) can compile a verified business glossary,
semantic join graph, and zero-hallucination Text-to-SQL agent over your entire storage fleet.

Fail-closed guarantees:
  * Reads SQLite strictly with `mode=ro` (zero lock contention on live scanners).
  * Redacts credential/sensitive paths (`awstorage.guards.is_sensitive` / `redact`) before
    writing ANY row to Postgres or YAML.
  * Never mutates or deletes files on disk.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from .guards import is_sensitive, redact

SCHEMA_NAME = "storage_ontology"

POSTGRES_DDL = f"""
CREATE SCHEMA IF NOT EXISTS {SCHEMA_NAME};

CREATE TABLE IF NOT EXISTS {SCHEMA_NAME}.volumes (
    node_id TEXT NOT NULL,
    mount_path TEXT NOT NULL,
    fs_type TEXT,
    total_gb NUMERIC(12,2) NOT NULL,
    used_gb NUMERIC(12,2) NOT NULL,
    free_gb NUMERIC(12,2) NOT NULL,
    used_pct NUMERIC(5,2) NOT NULL,
    captured_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (node_id, mount_path)
);
COMMENT ON TABLE {SCHEMA_NAME}.volumes IS 'Live disk volume capacity, utilization, and free headroom per AitherOS node.';
COMMENT ON COLUMN {SCHEMA_NAME}.volumes.used_pct IS 'Percentage of total volume capacity currently allocated (90%+ indicates critical pressure).';

CREATE TABLE IF NOT EXISTS {SCHEMA_NAME}.directory_trees (
    node_id TEXT NOT NULL,
    root_path TEXT NOT NULL,
    dir_path TEXT NOT NULL,
    depth INTEGER NOT NULL,
    size_gb NUMERIC(12,3) NOT NULL,
    file_count BIGINT NOT NULL,
    dir_count BIGINT NOT NULL DEFAULT 0,
    newest_mtime TIMESTAMPTZ,
    age_days NUMERIC(10,1),
    heuristic_class TEXT NOT NULL,
    refetchable BOOLEAN NOT NULL DEFAULT FALSE,
    classification_source TEXT NOT NULL DEFAULT 'heuristic',
    semantic_entity TEXT,
    importance_score NUMERIC(4,2),
    noise_score NUMERIC(4,2),
    reclaimable_gb NUMERIC(12,3) DEFAULT 0,
    recommended_action TEXT,
    duplicate_hint TEXT,
    human_verdict TEXT,
    snapshot_taken_at TIMESTAMPTZ,
    PRIMARY KEY (node_id, dir_path)
);
COMMENT ON TABLE {SCHEMA_NAME}.directory_trees IS 'Ranked directory trees across all scanned drives with staleness age, heuristic class, AI semantic entity, noise score, and recommended cleanup action.';
COMMENT ON COLUMN {SCHEMA_NAME}.directory_trees.age_days IS 'Days elapsed since the newest file inside this directory tree was modified.';
COMMENT ON COLUMN {SCHEMA_NAME}.directory_trees.noise_score IS '0.0 (essential active data) to 1.0 (high-confidence bloat, cache, or redundant noise).';
COMMENT ON COLUMN {SCHEMA_NAME}.directory_trees.importance_score IS '0.0 (disposable) to 1.0 (irreplaceable personal, operational, or live project data).';
COMMENT ON COLUMN {SCHEMA_NAME}.directory_trees.reclaimable_gb IS 'Conservative estimated gigabytes recoverable via quarantine, retention pruning, deduplication, or cold archival.';

CREATE TABLE IF NOT EXISTS {SCHEMA_NAME}.duplicate_clusters (
    node_id TEXT NOT NULL,
    sha256_prefix TEXT NOT NULL,
    sample_path TEXT NOT NULL,
    file_ext TEXT,
    file_size_mb NUMERIC(12,2) NOT NULL,
    copy_count INTEGER NOT NULL,
    wasted_gb NUMERIC(12,3) NOT NULL,
    captured_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (node_id, sha256_prefix)
);
COMMENT ON TABLE {SCHEMA_NAME}.duplicate_clusters IS 'Exact content-hash duplicate file groups detected by awstorage files index, ranked by wasted gigabytes.';

CREATE TABLE IF NOT EXISTS {SCHEMA_NAME}.cleanup_proposals (
    proposal_key TEXT PRIMARY KEY,
    node_id TEXT NOT NULL,
    dir_path TEXT NOT NULL,
    action TEXT NOT NULL,
    size_gb NUMERIC(12,3) NOT NULL,
    heuristic_class TEXT,
    status TEXT NOT NULL,
    auto_approved BOOLEAN NOT NULL DEFAULT FALSE,
    reason TEXT,
    created_at TIMESTAMPTZ
);
COMMENT ON TABLE {SCHEMA_NAME}.cleanup_proposals IS 'Governance-tracked storage cleanup proposals and agent deletion suggestions gated by Decision Cards.';
"""


def _norm(p: str) -> str:
    return str(p or "").replace("\\", "/").rstrip("/") or "/"


def _safe_path(p: str) -> str:
    s = _norm(p)
    return redact(s) if is_sensitive(s) else s


def _ts_iso(epoch: float | int | None) -> str | None:
    if not epoch:
        return None
    try:
        return datetime.fromtimestamp(float(epoch), tz=timezone.utc).isoformat()
    except (OSError, ValueError, TypeError):
        return None


def extract_storage_dataset(
    catalog_paths: Iterable[str | Path],
    *,
    files_db_paths: Iterable[str | Path] = (),
    triage_db_path: str | Path | None = None,
    min_tree_mb: float = 50.0,
    max_trees_per_root: int = 400,
    max_dupes_per_db: int = 250,
    include_local_volumes: bool = True,
) -> dict[str, list[dict[str, Any]]]:
    """Extract a redacted, normalized relational dataset from `awstorage` SQLite DBs."""
    now = time.time()
    captured_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    min_bytes = int(max(0.0, float(min_tree_mb)) * (1024**2))

    # Load semantic triage verdicts keyed by (node, path) if present.
    triage_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    triage_sources = list(catalog_paths) + ([triage_db_path] if triage_db_path else [])
    for tp in triage_sources:
        p = Path(tp)
        if not p.is_file():
            continue
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        try:
            has = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='semantic_triage'"
            ).fetchone()
            if has:
                for r in con.execute("SELECT * FROM semantic_triage ORDER BY id ASC").fetchall():
                    d = dict(r)
                    triage_by_key[(str(d["node"]), _norm(d["path"]))] = d
        finally:
            con.close()

    trees_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    proposals_by_key: dict[str, dict[str, Any]] = {}

    for cp in catalog_paths:
        p = Path(cp)
        if not p.is_file():
            continue
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        try:
            snaps = con.execute(
                "SELECT id, node, root, taken_at FROM snapshots ORDER BY id DESC"
            ).fetchall()
            latest_by_root: dict[str, dict[str, Any]] = {}
            for s in snaps:
                rkey = _norm(s["root"]).lower()
                if rkey not in latest_by_root:
                    latest_by_root[rkey] = dict(s)
            snap_list = list(latest_by_root.values())
            def _pts(val: Any) -> float | None:
                if not val:
                    return None
                try:
                    return datetime.fromisoformat(str(val).replace("Z", "+00:00")).timestamp()
                except ValueError:
                    return None
            ts_vals = [t for s in snap_list if (t := _pts(s.get("taken_at"))) is not None]
            newest_ts = max(ts_vals) if ts_vals else None
            if newest_ts is not None:
                snap_list = [s for s in snap_list if (_pts(s.get("taken_at")) or newest_ts) >= (newest_ts - 45 * 86400)]

            for s in snap_list:
                rows = con.execute(
                    """SELECT path, depth, bytes, files, dirs, newest_mtime, cls,
                              refetchable, source
                       FROM trees
                       WHERE snapshot_id = ? AND depth >= 1 AND bytes >= ?
                       ORDER BY bytes DESC LIMIT ?""",
                    (s["id"], min_bytes, int(max_trees_per_root)),
                ).fetchall()
                for r in rows:
                    raw_path = _norm(r["path"])
                    safe = _safe_path(raw_path)
                    node_id = str(s["node"])
                    mt = r["newest_mtime"]
                    age_days = round(max(0.0, (now - float(mt)) / 86400.0), 1) if mt else None
                    tv = triage_by_key.get((node_id, raw_path))
                    trees_by_key[(node_id, safe)] = {
                        "node_id": node_id,
                        "root_path": _safe_path(s["root"]),
                        "dir_path": safe,
                        "depth": int(r["depth"] or 1),
                        "size_gb": round(float(r["bytes"] or 0) / (1024**3), 3),
                        "file_count": int(r["files"] or 0),
                        "dir_count": int(r["dirs"] or 0),
                        "newest_mtime": _ts_iso(mt),
                        "age_days": age_days,
                        "heuristic_class": str(r["cls"] or "unknown"),
                        "refetchable": bool(r["refetchable"]),
                        "classification_source": (
                            str(tv["source"]) if tv else str(r["source"] or "heuristic")
                        ),
                        "semantic_entity": tv["semantic_entity"] if tv else None,
                        "importance_score": float(tv["importance_score"]) if tv else None,
                        "noise_score": float(tv["noise_score"]) if tv else None,
                        "reclaimable_gb": (
                            round(float(tv["reclaimable_bytes"] or 0) / (1024**3), 3) if tv else 0.0
                        ),
                        "recommended_action": tv["recommended_action"] if tv else None,
                        "duplicate_hint": _safe_path(tv["duplicate_hint"]) if (tv and tv.get("duplicate_hint")) else None,
                        "human_verdict": tv["human_report"] if tv else None,
                        "snapshot_taken_at": s.get("taken_at"),
                    }

            # Proposals table (if any).
            has_props = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='proposals'"
            ).fetchone()
            if has_props:
                pcols = {r[1] for r in con.execute("PRAGMA table_info(proposals)").fetchall()}
                if {"id", "path", "action", "status"}.issubset(pcols):
                    for r in con.execute("SELECT * FROM proposals ORDER BY id DESC LIMIT 200").fetchall():
                        d = dict(r)
                        nid = str(d.get("node") or "local")
                        pk = f"{p.name}:{nid}:{d['id']}"
                        proposals_by_key[pk] = {
                            "proposal_key": pk,
                            "node_id": nid,
                            "dir_path": _safe_path(str(d.get("path") or "")),
                            "action": str(d.get("action") or "review"),
                            "size_gb": round(float(d.get("bytes") or 0) / (1024**3), 3),
                            "heuristic_class": str(d.get("cls") or "unknown"),
                            "status": str(d.get("status") or "proposed"),
                            "auto_approved": bool(d.get("auto")),
                            "reason": str(d.get("why") or d.get("reason") or "")[:400],
                            "created_at": d.get("created_at") or captured_at,
                        }
        finally:
            con.close()

    # Exact duplicate clusters from files.db (read-only).
    dupes: list[dict[str, Any]] = []
    for fdb in files_db_paths:
        p = Path(fdb)
        if not p.is_file():
            continue
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        try:
            has_dg = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dupe_groups'"
            ).fetchone()
            if not has_dg:
                continue
            dcols = {r[1] for r in con.execute("PRAGMA table_info(dupe_groups)").fetchall()}
            if {"sha256", "wasted_bytes", "bytes", "count"}.issubset(dcols):
                rows = con.execute(
                    """SELECT dg.sha256, dg.bytes AS size_bytes, dg.count AS copies,
                              dg.wasted_bytes,
                              (SELECT f.node FROM files f WHERE f.sha256 = dg.sha256 LIMIT 1) AS node,
                              (SELECT f.path FROM files f WHERE f.sha256 = dg.sha256 LIMIT 1) AS sample_path
                       FROM dupe_groups dg
                       WHERE dg.wasted_bytes >= 10485760
                       ORDER BY dg.wasted_bytes DESC LIMIT ?""",
                    (int(max_dupes_per_db),),
                ).fetchall()
                for r in rows:
                    sp = _safe_path(str(r["sample_path"] or "(hashed-group)"))
                    dupes.append({
                        "node_id": str(r["node"] or "local"),
                        "sha256_prefix": str(r["sha256"])[:16],
                        "sample_path": sp,
                        "file_ext": Path(sp).suffix.lower() or "(none)",
                        "file_size_mb": round(float(r["size_bytes"] or 0) / (1024**2), 2),
                        "copy_count": int(r["copies"] or 2),
                        "wasted_gb": round(float(r["wasted_bytes"] or 0) / (1024**3), 3),
                        "captured_at": captured_at,
                    })
        except sqlite3.Error:
            continue
        finally:
            con.close()

    volumes: list[dict[str, Any]] = []
    if include_local_volumes:
        from .identity import list_volumes, whoami
        nid = whoami()
        for v in list_volumes():
            tot = int(v.get("total_bytes") or 0)
            free = int(v.get("free_bytes") or 0)
            if tot <= 0:
                continue
            used = max(0, tot - free)
            volumes.append({
                "node_id": nid,
                "mount_path": _norm(str(v.get("mount") or "/")),
                "fs_type": str(v.get("fs") or ""),
                "total_gb": round(tot / (1024**3), 2),
                "used_gb": round(used / (1024**3), 2),
                "free_gb": round(free / (1024**3), 2),
                "used_pct": round((used / tot) * 100.0, 2),
                "captured_at": captured_at,
            })

    return {
        "volumes": volumes,
        "directory_trees": list(trees_by_key.values()),
        "duplicate_clusters": dupes,
        "cleanup_proposals": list(proposals_by_key.values()),
    }


def _sql_literal(v: Any) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v).replace("'", "''")
    return f"'{s}'"


def build_sync_sql(dataset: Mapping[str, list[dict[str, Any]]]) -> str:
    """Emit idempotent transactional Postgres SQL (DDL + upsert refresh)."""
    parts = ["BEGIN;", POSTGRES_DDL]
    if dataset.get("volumes"):
        parts.append(f"TRUNCATE TABLE {SCHEMA_NAME}.volumes;")
        for r in dataset["volumes"]:
            cols = ("node_id", "mount_path", "fs_type", "total_gb", "used_gb", "free_gb", "used_pct", "captured_at")
            vals = ", ".join(_sql_literal(r.get(c)) for c in cols)
            parts.append(f"INSERT INTO {SCHEMA_NAME}.volumes ({', '.join(cols)}) VALUES ({vals}) ON CONFLICT (node_id, mount_path) DO UPDATE SET used_gb=EXCLUDED.used_gb, free_gb=EXCLUDED.free_gb, used_pct=EXCLUDED.used_pct, captured_at=EXCLUDED.captured_at;")
    if dataset.get("directory_trees"):
        parts.append(f"TRUNCATE TABLE {SCHEMA_NAME}.directory_trees;")
        cols = (
            "node_id", "root_path", "dir_path", "depth", "size_gb", "file_count", "dir_count",
            "newest_mtime", "age_days", "heuristic_class", "refetchable", "classification_source",
            "semantic_entity", "importance_score", "noise_score", "reclaimable_gb",
            "recommended_action", "duplicate_hint", "human_verdict", "snapshot_taken_at",
        )
        for r in dataset["directory_trees"]:
            vals = ", ".join(_sql_literal(r.get(c)) for c in cols)
            parts.append(f"INSERT INTO {SCHEMA_NAME}.directory_trees ({', '.join(cols)}) VALUES ({vals}) ON CONFLICT (node_id, dir_path) DO NOTHING;")
    if dataset.get("duplicate_clusters"):
        parts.append(f"TRUNCATE TABLE {SCHEMA_NAME}.duplicate_clusters;")
        cols = ("node_id", "sha256_prefix", "sample_path", "file_ext", "file_size_mb", "copy_count", "wasted_gb", "captured_at")
        for r in dataset["duplicate_clusters"]:
            vals = ", ".join(_sql_literal(r.get(c)) for c in cols)
            parts.append(f"INSERT INTO {SCHEMA_NAME}.duplicate_clusters ({', '.join(cols)}) VALUES ({vals}) ON CONFLICT (node_id, sha256_prefix) DO NOTHING;")
    if dataset.get("cleanup_proposals"):
        parts.append(f"TRUNCATE TABLE {SCHEMA_NAME}.cleanup_proposals;")
        cols = ("proposal_key", "node_id", "dir_path", "action", "size_gb", "heuristic_class", "status", "auto_approved", "reason", "created_at")
        for r in dataset["cleanup_proposals"]:
            vals = ", ".join(_sql_literal(r.get(c)) for c in cols)
            parts.append(f"INSERT INTO {SCHEMA_NAME}.cleanup_proposals ({', '.join(cols)}) VALUES ({vals}) ON CONFLICT (proposal_key) DO NOTHING;")
    parts.append("COMMIT;")
    return "\n".join(parts) + "\n"


def sync_to_postgres(
    dataset: Mapping[str, list[dict[str, Any]]],
    *,
    pg_dsn: str | None = None,
    podman_container: str | None = None,
    pg_user: str = "auto_ontology",
    pg_db: str = "auto_ontology",
    dry_run: bool = False,
) -> dict[str, Any]:
    """Execute transactional sync into Postgres via `psql` or `podman exec psql`."""
    sql = build_sync_sql(dataset)
    counts = {k: len(v) for k, v in dataset.items()}
    if dry_run:
        return {"ok": True, "dry_run": True, "counts": counts, "sql_bytes": len(sql)}

    if pg_dsn and shutil.which("psql"):
        cmd = ["psql", pg_dsn, "-v", "ON_ERROR_STOP=1", "-q"]
    elif podman_container and shutil.which("podman"):
        cmd = ["podman", "exec", "-i", podman_container, "psql", "-U", pg_user, "-d", pg_db, "-v", "ON_ERROR_STOP=1", "-q"]
    else:
        return {"ok": False, "error": "neither psql (with pg_dsn) nor podman_container is available", "counts": counts}

    proc = subprocess.run(cmd, input=sql, text=True, capture_output=True, timeout=120, check=False)
    if proc.returncode != 0:
        return {"ok": False, "exit_code": proc.returncode, "error": (proc.stderr or proc.stdout)[-600:], "counts": counts}
    return {"ok": True, "dry_run": False, "counts": counts, "schema": SCHEMA_NAME}


def render_ossie_yaml(database_name: str = "auto_ontology") -> str:
    """Declarative Apache Ossie v0.2.0 / NVIDIA Auto-Ontology YAML semantic model for storage."""
    db = database_name or "auto_ontology"
    return f"""version: 0.2.0.dev0
name: aither_storage_prospector_ontology
datasets:
- name: storage_volumes
  source: {db}.{SCHEMA_NAME}.volumes
  description: Live disk volume capacity, utilization percentage, and free headroom per AitherOS node.
  unique_keys:
  - - node_id
    - mount_path
  fields:
  - name: node_id
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: node_id
    datatype: String
    description: AitherOS node identifier owning the volume.
  - name: mount_path
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: mount_path
    datatype: String
    description: Drive letter or POSIX mount point (e.g. /, /var/mnt/d, D:/).
  - name: fs_type
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: fs_type
    datatype: String
    description: Filesystem type (ext4, NTFS, 9p).
  - name: total_gb
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: total_gb
    datatype: Decimal
    description: Total volume capacity in gigabytes.
  - name: used_gb
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: used_gb
    datatype: Decimal
    description: Allocated disk space in gigabytes.
  - name: free_gb
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: free_gb
    datatype: Decimal
    description: Available free disk headroom in gigabytes.
  - name: used_pct
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: used_pct
    datatype: Decimal
    description: Percentage of volume currently used; >= 85% indicates storage pressure.

- name: storage_directory_trees
  source: {db}.{SCHEMA_NAME}.directory_trees
  description: Ranked filesystem directory trees with staleness age, AI semantic classification, noise score, cross-drive duplicate hints, and human-readable cleanup verdicts.
  unique_keys:
  - - node_id
    - dir_path
  fields:
  - name: node_id
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: node_id
    datatype: String
    description: Node identifier that scanned this directory tree.
  - name: root_path
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: root_path
    datatype: String
    description: Scan root volume or folder (e.g. D:/, E:/, /root).
  - name: dir_path
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: dir_path
    datatype: String
    description: Full normalized path of the indexed directory tree.
  - name: size_gb
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: size_gb
    datatype: Decimal
    description: Total size of the directory tree in gigabytes.
  - name: file_count
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: file_count
    datatype: Integer
    description: Number of files inside this directory tree.
  - name: age_days
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: age_days
    datatype: Decimal
    description: Days since the newest file inside this directory tree was modified (staleness metric).
  - name: heuristic_class
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: heuristic_class
    datatype: String
    description: Offline rule-based awstorage class (backup, model-weights, package-cache, build-temp, vm-disk, media, unknown).
  - name: semantic_entity
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: semantic_entity
    datatype: String
    description: AI Prospector semantic category (redundant_backup_pile, stale_important_archive, decommissioned_service_data, cross_drive_duplicate, stale_model_cache, active_deploy_root).
  - name: importance_score
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: importance_score
    datatype: Decimal
    description: Estimated data importance from 0.0 (disposable) to 1.0 (irreplaceable active/personal asset).
  - name: noise_score
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: noise_score
    datatype: Decimal
    description: Likelihood of bloat, clutter, or redundancy from 0.0 to 1.0 (>= 0.65 is a high-confidence noise candidate).
  - name: reclaimable_gb
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: reclaimable_gb
    datatype: Decimal
    description: Conservative estimated gigabytes reclaimable via deduplication, retention pruning, quarantine, or cold archival.
  - name: recommended_action
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: recommended_action
    datatype: String
    description: Recommended governance action (keep, review_stale_important, prune_retention, deduplicate, archive_cold, quarantine, compact_vhdx, review).
  - name: duplicate_hint
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: duplicate_hint
    datatype: String
    description: Overlapping sibling or cross-drive duplicate directory path(s), if detected.
  - name: human_verdict
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: human_verdict
    datatype: String
    description: Plain-English semantic triage explanation describing what this directory is, why it is stale or noisy, and what to do.

- name: storage_duplicate_clusters
  source: {db}.{SCHEMA_NAME}.duplicate_clusters
  description: Exact SHA-256 content-hash duplicate file groups detected across indexed roots, ranked by wasted gigabytes.
  unique_keys:
  - - node_id
    - sha256_prefix
  fields:
  - name: node_id
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: node_id
    datatype: String
    description: Node holding the duplicate cluster.
  - name: sample_path
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: sample_path
    datatype: String
    description: Representative redacted path for one copy in the duplicate group.
  - name: file_ext
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: file_ext
    datatype: String
    description: Lower-cased file extension of the duplicated asset.
  - name: copy_count
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: copy_count
    datatype: Integer
    description: Total number of byte-identical copies found.
  - name: wasted_gb
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: wasted_gb
    datatype: Decimal
    description: Reclaimable duplicate bytes in gigabytes (keeping one canonical copy).

- name: storage_cleanup_proposals
  source: {db}.{SCHEMA_NAME}.cleanup_proposals
  description: Decision-Card-gated storage cleanup proposals and agent suggestions.
  unique_keys:
  - - proposal_key
  fields:
  - name: node_id
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: node_id
    datatype: String
    description: Node owning the proposed cleanup target.
  - name: dir_path
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: dir_path
    datatype: String
    description: Target directory path for the proposal.
  - name: action
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: action
    datatype: String
    description: Proposed action (delete, compress, backup-then-delete, review, prune-engine).
  - name: size_gb
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: size_gb
    datatype: Decimal
    description: Gigabytes affected by the proposal.
  - name: status
    expression:
      dialects:
      - dialect: ANSI_SQL
        expression: status
    datatype: String
    description: Governance lifecycle status (proposed, card_raised, approved, applied, rejected).
"""

