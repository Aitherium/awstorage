"""fleet_sync.py -- Integrate Storage Prospector with AitherStrata and AitherNexus.

Closes the sovereign four-layer storage intelligence loop:
  1. awstorage + Storage Prospector  -> measures & semantically triages drives
  2. PostgreSQL + NVIDIA Auto-Ontology -> structured Text-to-SQL warehouse
  3. AitherStrata (:8136)            -> audit inventory ingest + verified cold-archive plane
  4. AitherNexus  (:8122)            -> semantic vector RAG recall (even after files move to cold tier!)

Design invariants:
  * Stdlib-only (urllib + ssl + hashlib + base64).
  * TLS verified against AitherOS internal CA (`ca-chain.pem`) for all HTTPS calls --
    never `verify=False` on production routes.
  * Fail-closed redaction: every sensitive path (`awstorage.guards.is_sensitive`) is
    redacted, and credential-shaped strings are scrubbed before writing to Strata or Nexus.
  * Read-only on user files: pushes audit metadata, manifests, and Nexus index docs;
    never deletes local files.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sqlite3
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from .guards import is_sensitive, redact
from .prospect import _human_age, _human_bytes, render_triage_markdown
from .strata import DEFAULT_URL as DEFAULT_STRATA_URL, StrataTarget, find_ca

DEFAULT_NEXUS_URL = "http://127.0.0.1:8122"
DEFAULT_NEXUS_COLLECTION = "storage_prospector"

_SECRET_RE = re.compile(
    r"(-----BEGIN [A-Z ]*PRIVATE KEY-----|\bsk-ant-[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{24,}"
    r"|\bgh[pousr]_[A-Za-z0-9]{24,}|\bAKIA[0-9A-Z]{16}\b|\bxox[abprs]-[A-Za-z0-9-]{10,})"
)

# Map semantic entities / actions into Strata's fail-closed 4-class audit enum.
_STRATA_CLASS_BY_ACTION = {
    "keep": "PROTECTED",
    "compact_vhdx": "PROTECTED",
    "archive_cold": "ARCHIVABLE",
    "review_stale_important": "ARCHIVABLE",
    "prune_retention": "ARCHIVABLE",
    "deduplicate": "ARCHIVABLE",
    "quarantine": "RECLAIMABLE",
    "review": "UNKNOWN",
}


def _safe_path(path: str) -> str:
    norm = str(path or "").replace("\\", "/").rstrip("/") or "/"
    return redact(norm) if is_sensitive(norm) else norm


def _scrub_text(text: str) -> str:
    return _SECRET_RE.sub("[REDACTED_SECRET]", str(text or ""))


def _norm_slug(path: str) -> str:
    s = _safe_path(path).replace(":", "").strip("/")
    s = re.sub(r"[^A-Za-z0-9._/-]+", "_", s)
    return s or "root"


def strata_archive_uri_for(node_id: str, path: str, tier: str = "cold") -> str:
    """Canonical AitherStrata cold-archive URI for a directory tree."""
    safe_node = re.sub(r"[^A-Za-z0-9._-]+", "_", str(node_id or "local"))
    return f"aither://{tier}/prospector-archive/{safe_node}/{_norm_slug(path)}"


def load_triage_report(source: str | Path | Mapping[str, Any]) -> dict[str, Any]:
    """Load a triage report from a dict, a JSON file, or a `semantic_triage` SQLite DB."""
    if isinstance(source, Mapping):
        return dict(source)
    p = Path(source)
    if not p.is_file():
        raise FileNotFoundError(f"triage source not found: {p}")
    if p.suffix.lower() == ".json":
        return json.loads(p.read_text(encoding="utf-8"))
    con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute(
            """SELECT * FROM semantic_triage
               WHERE id IN (SELECT MAX(id) FROM semantic_triage GROUP BY node, path)
               ORDER BY reclaimable_bytes DESC, bytes DESC"""
        ).fetchall()
        verdicts: list[dict[str, Any]] = []
        triaged_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for r in rows:
            d = dict(r)
            ctx = {}
            try:
                ctx = json.loads(d.get("context_json") or "{}")
            except ValueError:
                ctx = {}
            verdicts.append({
                "snapshot_id": d.get("snapshot_id"),
                "node": d["node"],
                "root": d["root"],
                "path": d["path"],
                "depth": int(d.get("depth") or 1),
                "bytes": int(d.get("bytes") or 0),
                "files": int(d.get("files") or 0),
                "age_days": d.get("age_days"),
                "newest_mtime": d.get("newest_mtime"),
                "heuristic_cls": d.get("heuristic_cls") or "unknown",
                "refetchable": bool(d.get("refetchable")),
                "semantic_entity": d["semantic_entity"],
                "importance_score": float(d.get("importance_score") or 0.5),
                "noise_score": float(d.get("noise_score") or 0.5),
                "reclaimable_bytes": int(d.get("reclaimable_bytes") or 0),
                "recommended_action": d["recommended_action"],
                "duplicate_hint": d.get("duplicate_hint"),
                "human_report": d["human_report"],
                "context": ctx,
                "source": d.get("source") or "heuristic+context",
                "triaged_at": d.get("triaged_at") or triaged_at,
            })
            triaged_at = d.get("triaged_at") or triaged_at
        return {
            "ok": True,
            "triaged_at": triaged_at,
            "verdicts_count": len(verdicts),
            "estimated_reclaimable_bytes": sum(v["reclaimable_bytes"] for v in verdicts),
            "verdicts": verdicts,
        }
    finally:
        con.close()


def _http_json(
    method: str,
    url: str,
    *,
    body: dict[str, Any] | None = None,
    headers: Mapping[str, str] | None = None,
    ca_bundle: str | None = None,
    timeout_s: float = 30.0,
) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    ctx = None
    if url.startswith("https://"):
        ca = ca_bundle or find_ca()
        if ca and os.path.isfile(ca):
            ctx = ssl.create_default_context(cafile=ca)
        else:
            ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout_s, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except ValueError:
                return resp.status, {"raw": raw[:400]}
    except urllib.error.HTTPError as exc:
        err_raw = exc.read().decode("utf-8", errors="replace")[:400]
        return exc.code, {"error": err_raw}


def sync_triage_to_strata(
    report: Mapping[str, Any],
    *,
    strata_url: str | None = None,
    internal_key: str = "",
    ca_bundle: str | None = None,
    write_manifest: bool = True,
    tier: str = "warm",
    archive_tier: str = "cold",
    transport: Callable[..., tuple[int, Any]] | None = None,
    insecure_http_for_tests: bool = False,
) -> dict[str, Any]:
    """Push Storage Prospector verdicts into AitherStrata audit inventory AND persist
    verified SHA-256 triage manifests under `aither://<tier>/prospector/fleet/`."""
    base = (strata_url or os.environ.get("AITHERSTRATA_URL") or DEFAULT_STRATA_URL).rstrip("/")
    ca = ca_bundle or find_ca()
    send = transport or _http_json
    headers = {"X-Caller-Service": "awstorage", "X-Caller-Type": "platform"}
    if internal_key:
        headers["X-Internal-Key"] = internal_key

    verdicts = list(report.get("verdicts") or [])
    collected_at = str(report.get("triaged_at") or datetime.now(timezone.utc).isoformat(timespec="seconds"))
    by_node: dict[str, list[dict[str, Any]]] = {}
    for v in verdicts:
        nid = str(v.get("node") or "local")
        safe_p = _safe_path(str(v.get("path") or ""))
        act = str(v.get("recommended_action") or "review")
        ent = str(v.get("semantic_entity") or "unknown_review")
        cls = "PROTECTED" if ent in ("active_deploy_root", "service_state_protected", "vm_virtual_disk") else _STRATA_CLASS_BY_ACTION.get(act, "UNKNOWN")
        archive_uri = strata_archive_uri_for(nid, safe_p, tier=archive_tier) if cls == "ARCHIVABLE" else None
        by_node.setdefault(nid, []).append({
            "path": safe_p,
            "storage_class": "host",
            "size_bytes": int(v.get("bytes") or 0),
            "file_type": "directory",
            "classification": cls,
            "confidence_score": round(float(v.get("noise_score") or 0.5), 2),
            "classification_reason": _scrub_text(str(v.get("human_report") or ""))[:400],
            "source_collector": "storage_prospector",
            "reported_at": collected_at,
            "metadata": {
                "node_id": nid,
                "semantic_entity": ent,
                "recommended_action": act,
                "importance_score": v.get("importance_score"),
                "noise_score": v.get("noise_score"),
                "reclaimable_bytes": int(v.get("reclaimable_bytes") or 0),
                "age_days": v.get("age_days"),
                "duplicate_hint": _safe_path(v["duplicate_hint"]) if v.get("duplicate_hint") else None,
                "strata_archive_uri": archive_uri,
                "source": v.get("source"),
            },
        })

    audit_results: dict[str, Any] = {}
    errors: list[str] = []
    for nid, items in by_node.items():
        status, resp = send(
            "POST",
            f"{base}/strata/audit/inventory/{urllib.parse.quote(nid, safe='')}",
            body={"items": items, "collected_at": collected_at},
            headers=headers,
            ca_bundle=ca,
            timeout_s=60.0,
        )
        audit_results[nid] = {"http_status": status, "items_sent": len(items), "response": resp}
        if status >= 300:
            errors.append(f"audit/{nid}: HTTP {status} {resp}")

    manifests: dict[str, Any] = {}
    if write_manifest and verdicts:
        redacted_report = {
            **report,
            "verdicts": [
                {
                    **{k: v for k, v in item.items() if k != "context"},
                    "path": _safe_path(str(item.get("path") or "")),
                    "human_report": _scrub_text(str(item.get("human_report") or "")),
                    "strata_archive_uri": strata_archive_uri_for(
                        str(item.get("node") or "local"), str(item.get("path") or ""), tier=archive_tier
                    ),
                }
                for item in verdicts
            ],
        }
        md_bytes = _scrub_text(render_triage_markdown(redacted_report)).encode("utf-8")
        json_bytes = json.dumps(redacted_report, indent=2).encode("utf-8")
        objs = {
            "latest-triage.json": (json_bytes, "json"),
            "latest-report.md": (md_bytes, "markdown"),
        }
        for name, (raw_bytes, ftype) in objs.items():
            rel_path = f"prospector/fleet/{name}"
            vpath = f"aither://{tier}/{rel_path}"
            sha = hashlib.sha256(raw_bytes).hexdigest()
            if transport is not None:
                st, r = send(
                    "POST",
                    f"{base}/strata/write",
                    body={
                        "path": vpath,
                        "content": base64.b64encode(raw_bytes).decode("ascii"),
                        "tier": tier,
                        "file_type": ftype,
                        "tags": ["storage-prospector", "auto-ontology"],
                        "metadata": {"sha256": sha, "verdicts": len(verdicts)},
                    },
                    headers=headers,
                    ca_bundle=ca,
                    timeout_s=60.0,
                )
                manifests[name] = {"uri": vpath, "size": len(raw_bytes), "sha256": sha, "http_status": st, "verified": st < 300}
                if st >= 300:
                    errors.append(f"write {vpath}: HTTP {st} {r}")
            else:
                target = StrataTarget(
                    tier=tier,
                    url=base,
                    key=internal_key,
                    ca=ca,
                    timeout=60.0,
                    insecure_http_for_tests=insecure_http_for_tests,
                )
                try:
                    v_resp = target.upload_verified(
                        rel_path,
                        raw_bytes,
                        sha,
                        metadata={
                            "sha256": sha,
                            "verdicts": len(verdicts),
                            "tags": ["storage-prospector", "auto-ontology"],
                            "file_type": ftype,
                        },
                    )
                    manifests[name] = {
                        "uri": vpath,
                        "size": len(raw_bytes),
                        "sha256": sha,
                        "verified": True,
                        "verification": v_resp,
                    }
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"strata manifest {vpath}: {type(exc).__name__}: {exc}")
                    manifests[name] = {"uri": vpath, "verified": False, "error": str(exc)[:240]}

    return {
        "ok": len(errors) == 0,
        "strata_url": base,
        "nodes_synced": list(by_node.keys()),
        "total_items_pushed": sum(len(v) for v in by_node.values()),
        "audit": audit_results,
        "manifests": manifests,
        "errors": errors,
    }


def sync_triage_to_nexus(
    report: Mapping[str, Any],
    *,
    nexus_url: str | None = None,
    internal_key: str = "",
    collection: str = DEFAULT_NEXUS_COLLECTION,
    tenant_id: str = "platform",
    ca_bundle: str | None = None,
    transport: Callable[..., tuple[int, Any]] | None = None,
) -> dict[str, Any]:
    """Ingest redacted Storage Prospector verdicts into AitherNexus for semantic RAG recall.

    Every triaged folder becomes searchable in Nexus (`POST /search`, collection
    `storage_prospector`) -- carrying its path, semantic entity, staleness, size,
    duplicate peers, AI verdict, and canonical AitherStrata cold-archive URI.
    """
    base = (nexus_url or os.environ.get("AITHERNEXUS_URL") or DEFAULT_NEXUS_URL).rstrip("/")
    ca = ca_bundle or find_ca()
    send = transport or _http_json
    headers = {"X-Caller-Service": "awstorage", "X-Caller-Type": "platform"}
    if internal_key:
        headers["X-Internal-Key"] = internal_key

    verdicts = list(report.get("verdicts") or [])
    triaged_at = str(report.get("triaged_at") or datetime.now(timezone.utc).isoformat(timespec="seconds"))
    ingested = 0
    errors: list[str] = []
    doc_ids: list[str] = []

    for v in verdicts:
        nid = str(v.get("node") or "local")
        safe_p = _safe_path(str(v.get("path") or ""))
        size_gb = round(float(v.get("bytes") or 0) / (1024**3), 2)
        reclaim_gb = round(float(v.get("reclaimable_bytes") or 0) / (1024**3), 2)
        ent = str(v.get("semantic_entity") or "unknown_review")
        act = str(v.get("recommended_action") or "review")
        age_days = v.get("age_days")
        dupe_hint = _safe_path(v["duplicate_hint"]) if v.get("duplicate_hint") else ""
        strata_uri = strata_archive_uri_for(nid, safe_p)
        verdict_text = _scrub_text(str(v.get("human_report") or ""))
        ctx = v.get("context") or {}
        subdirs = ", ".join(str(s) for s in (ctx.get("subdirs") or [])[:8])

        content = (
            f"Storage Prospector Directory Profile: {safe_p} (node: {nid})\n"
            f"Size: {_human_bytes(v.get('bytes') or 0)} ({int(v.get('files') or 0):,} files) | "
            f"Last modified: {_human_age(age_days)} ago | Heuristic class: {v.get('heuristic_cls', 'unknown')}\n"
            f"Semantic Entity: {ent} | Importance: {v.get('importance_score')} | "
            f"Noise Score: {v.get('noise_score')} | Recommended Action: {act} "
            f"(Est. reclaimable: {reclaim_gb} GB)\n"
            + (f"Duplicate / Overlapping Trees: {dupe_hint}\n" if dupe_hint else "")
            + (f"Top Subdirectories: {subdirs}\n" if subdirs else "")
            + f"AitherStrata Cold Archive URI: {strata_uri}\n"
            + f"AI Verdict: {verdict_text}\n"
        )
        payload = {
            "content": _scrub_text(content),
            "title": f"[{nid}] {safe_p} ({ent}, {size_gb} GB)",
            "source_type": "api",
            "content_type": "text",
            "collection": collection,
            "chunk": False,
            "metadata": {
                "tenant_id": tenant_id,
                "source_collector": "storage_prospector",
                "kind": "storage_prospector_verdict",
                "node_id": nid,
                "dir_path": safe_p,
                "root_path": _safe_path(str(v.get("root") or "")),
                "size_gb": size_gb,
                "reclaimable_gb": reclaim_gb,
                "age_days": age_days,
                "semantic_entity": ent,
                "importance_score": v.get("importance_score"),
                "noise_score": v.get("noise_score"),
                "recommended_action": act,
                "duplicate_hint": dupe_hint or None,
                "strata_archive_uri": strata_uri,
                "source": v.get("source"),
                "triaged_at": triaged_at,
            },
        }
        status, resp = send("POST", f"{base}/ingest", body=payload, headers=headers, ca_bundle=ca, timeout_s=30.0)
        if status < 300:
            ingested += 1
            if isinstance(resp, dict):
                did = resp.get("document_id") or resp.get("id") or (resp.get("document_ids") or [None])[0]
                if did:
                    doc_ids.append(str(did))
        else:
            errors.append(f"ingest {safe_p}: HTTP {status} {resp}")

    return {
        "ok": len(errors) == 0 and ingested == len(verdicts),
        "nexus_url": base,
        "collection": collection,
        "ingested": ingested,
        "attempted": len(verdicts),
        "document_ids": doc_ids[:20],
        "errors": errors[:15],
    }


def search_nexus_storage(
    query: str,
    *,
    nexus_url: str | None = None,
    internal_key: str = "",
    collection: str = DEFAULT_NEXUS_COLLECTION,
    tenant_id: str = "platform",
    limit: int = 8,
    ca_bundle: str | None = None,
    transport: Callable[..., tuple[int, Any]] | None = None,
) -> dict[str, Any]:
    """Semantic vector recall over triaged storage directories & cold archives in AitherNexus."""
    base = (nexus_url or os.environ.get("AITHERNEXUS_URL") or DEFAULT_NEXUS_URL).rstrip("/")
    ca = ca_bundle or find_ca()
    send = transport or _http_json
    headers = {"X-Caller-Service": "awstorage", "X-Caller-Type": "platform"}
    if internal_key:
        headers["X-Internal-Key"] = internal_key
    body: dict[str, Any] = {
        "query": str(query),
        "collection": collection,
        "limit": int(limit),
    }
    if tenant_id is not None:
        body["filters"] = {"tenant_id": str(tenant_id)}
    status, resp = send(
        "POST",
        f"{base}/search",
        body=body,
        headers=headers,
        ca_bundle=ca,
        timeout_s=20.0,
    )
    if status >= 300:
        return {"ok": False, "http_status": status, "error": resp}
    results = resp.get("results") if isinstance(resp, dict) else resp
    return {"ok": True, "collection": collection, "query": query, "count": len(results or []), "results": results or []}
