"""prospect.py -- Semantic Filesystem Prospector & AI Noise-Killer.

Bridges `awstorage` (byte-accurate directory/file inventories, mtimes, duplicate groups,
fail-closed guards, git cleanliness) with Prospector-style directory understanding and
local LLM triage so any drive -- a 4 TB workstation or a 256 GB laptop -- produces an
actionable, plain-English report:

    "This seems important (old project / archive), but it is 3.1 years old, hasn't been
     touched since 2023-10-14, and holds 42.3 GB -- archive to cold storage or review."

Design invariants:
  * Stdlib-only inside `awstorage`: speaks HTTP via `urllib.request` only when an explicit
    OpenAI-compatible endpoint (`--llm-url`) or `complete(prompt) -> str` callable is passed;
    works 100% offline with deterministic context+heuristic triage otherwise.
  * Read-only on the inspected filesystem: NEVER deletes, moves, or mutates user files.
    Never reads credential/sensitive files (`awstorage.guards.is_sensitive`), never follows
    symlinks or junctions (`awstorage._fs.is_link`).
  * Honest provenance: every verdict records `source` (`"llm:<model>"` vs
    `"heuristic+context"`) so an offline heuristic verdict never masquerades as AI.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from ._fs import is_link, scan
from .catalog import Catalog
from .classify import classify_snapshot
from .gitcheck import repo_state
from .guards import Guards, is_sensitive

# Rich semantic ontology vocabulary for filesystem directories.
SEMANTIC_ENTITIES = (
    "active_workspace",            # live code repo / active project recently modified
    "active_deploy_root",          # live container/service bind-mount or canonical deploy root
    "stale_important_archive",     # looks valuable (docs/projects/personal) but untouched for months/years
    "redundant_backup_pile",       # huge/overlapping backup or snapshot trees needing retention cap
    "decommissioned_service_data", # leftover data from retired services (e.g. standalone media-forge)
    "stale_model_cache",           # large model weights/checkpoints untouched or superseded
    "agent_session_debris",        # scratchpads, old worktrees, agent conversation/brain bloat
    "orphan_temp_or_stale_file",   # .stale-*, temp, build-temp, rescue dumps
    "cross_drive_duplicate",       # mirrored/duplicated tree across drives or sibling folders
    "cold_media_library",          # large media/renders suitable for cold tier or dedup
    "vm_virtual_disk",             # WSL2/Hyper-V .vhdx / .iso images (compactable, never rm)
    "package_or_build_cache",      # pip/npm/cargo/node_modules/dist/build caches
    "service_state_protected",     # databases, vaults, TLS, live volumes -- DO NOT DELETE
    "unknown_review",              # genuinely ambiguous; needs human look
)

RECOMMENDED_ACTIONS = (
    "keep",
    "review_stale_important",
    "prune_retention",
    "deduplicate",
    "archive_cold",
    "quarantine",
    "compact_vhdx",
    "review",
)

# Small non-secret descriptor files safe to peek at (first _SNIPPET_BYTES only).
_CLUE_FILENAMES = (
    "README.md", "readme.md", "README.txt", "package.json", "pyproject.toml",
    "Cargo.toml", "go.mod", "docker-compose.yml", "compose.yaml", "manifest.json",
)
_SNIPPET_BYTES = 600
_MAX_SAMPLE_ENTRIES = 60

# Known decommissioned / high-signal directory patterns (extensible via active_mounts).
_DECOMMISSIONED_RE = re.compile(
    r"(^|/)(media[-_]?forge|legacy[-_]?debian|old[-_]?backup|offload[-_]|cold[-_]from[-_]|aither[-_]recover)(/|$)",
    re.I,
)
_AGENT_DEBRIS_RE = re.compile(
    r"(^|/)(\.gemini/antigravity/(brain|scratch|conversations)|\.claude/worktrees|worktrees?|offsite-work|wt-[a-z0-9_-]+|e-repos-rescue)(/|$)",
    re.I,
)
_STALE_ORPHAN_RE = re.compile(
    r"(\.stale[-_.]|\.old$|\.bak$|\.tmp$|temp|staging|aither-models-stage)",
    re.I,
)
_BACKUP_RE = re.compile(r"(^|/)(backups?|snapshots?|archives?|users-[a-z0-9_-]+-archive)(/|$)", re.I)

_TRIAGE_SCHEMA = """
CREATE TABLE IF NOT EXISTS semantic_triage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id INTEGER,
    node TEXT NOT NULL,
    root TEXT NOT NULL,
    path TEXT NOT NULL,
    depth INTEGER NOT NULL DEFAULT 1,
    bytes INTEGER NOT NULL DEFAULT 0,
    files INTEGER NOT NULL DEFAULT 0,
    age_days REAL,
    newest_mtime REAL,
    heuristic_cls TEXT,
    refetchable INTEGER DEFAULT 0,
    semantic_entity TEXT NOT NULL,
    importance_score REAL NOT NULL DEFAULT 0.5,
    noise_score REAL NOT NULL DEFAULT 0.5,
    reclaimable_bytes INTEGER NOT NULL DEFAULT 0,
    recommended_action TEXT NOT NULL,
    duplicate_hint TEXT,
    human_report TEXT NOT NULL,
    context_json TEXT,
    source TEXT NOT NULL,
    triaged_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_semantic_triage_node_path ON semantic_triage(node, path);
CREATE INDEX IF NOT EXISTS idx_semantic_triage_triaged_at ON semantic_triage(triaged_at);
"""


def _norm_path(p: str) -> str:
    return str(p or "").replace("\\", "/").rstrip("/") or "/"


def _win_to_wsl_path(p: str) -> Path | None:
    """Best-effort map Windows path `D:/foo` -> `/var/mnt/d/foo` or `/mnt/d/foo` on Linux."""
    raw = str(p or "")
    if os.path.exists(raw):
        return Path(raw)
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", raw)
    if m and os.name != "nt":
        drv = m.group(1).lower()
        rest = m.group(2).replace("\\", "/")
        for base in ("/var/mnt", "/mnt"):
            cand = Path(base) / drv / rest
            if cand.exists():
                return cand
    return None


def _human_bytes(n: int | float) -> str:
    val = float(max(0, n or 0))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TB"


def _human_age(age_days: float | None) -> str:
    if age_days is None:
        return "unknown age"
    if age_days < 1:
        return "<1 day"
    if age_days < 60:
        return f"{int(round(age_days))} days"
    if age_days < 365:
        return f"{age_days / 30.4:.1f} months"
    return f"{age_days / 365.25:.1f} years"


def inspect_tree_context(
    path: str,
    *,
    guards: Guards | None = None,
    max_entries: int = _MAX_SAMPLE_ENTRIES,
) -> dict[str, Any]:
    """Safely peek inside *path* without reading secrets or following links.

    Returns bounded directory structure clues: top subdirs, extension histogram,
    largest direct files, git cleanliness (if `.git` present), and up to 2 short
    non-secret header snippets (README/manifest). Never raises.
    """
    g = guards or Guards()
    resolved = _win_to_wsl_path(path)
    out: dict[str, Any] = {
        "accessible": False,
        "subdirs": [],
        "extensions": {},
        "sample_files": [],
        "stale_files": [],
        "snippets": {},
        "git": None,
        "sensitive_skipped": 0,
    }
    if resolved is None or not resolved.exists() or is_link(resolved) or not resolved.is_dir():
        return out
    if is_sensitive(str(resolved)) or g.refusal(str(resolved)) and "sensitive" in str(g.refusal(str(resolved))):
        out["sensitive_skipped"] = 1
        return out

    out["accessible"] = True
    exts: dict[str, int] = {}
    subdirs: list[str] = []
    files: list[tuple[int, str]] = []
    stale_hits: list[dict[str, Any]] = []
    now = time.time()

    try:
        with os.scandir(resolved) as it:
            for i, entry in enumerate(it):
                if i >= max_entries:
                    break
                try:
                    ep = Path(entry.path)
                    if is_link(ep):
                        continue
                    if is_sensitive(entry.path):
                        out["sensitive_skipped"] += 1
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        subdirs.append(entry.name)
                    elif entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        ext = Path(entry.name).suffix.lower() or "(none)"
                        exts[ext] = exts.get(ext, 0) + 1
                        files.append((st.st_size, entry.name))
                        if _STALE_ORPHAN_RE.search(entry.name) and st.st_size >= 50 * 1024 * 1024:
                            stale_hits.append({
                                "name": entry.name,
                                "bytes": st.st_size,
                                "age_days": round(max(0.0, (now - st.st_mtime) / 86400.0), 1),
                            })
                except OSError:
                    continue
    except OSError:
        return out

    files.sort(reverse=True)
    out["subdirs"] = sorted(subdirs)[:15]
    out["extensions"] = dict(sorted(exts.items(), key=lambda kv: -kv[1])[:10])
    out["sample_files"] = [
        {"name": name, "bytes": sz} for sz, name in files[:10]
    ]
    out["stale_files"] = stale_hits[:5]

    # Git status if this directory itself is a repo root.
    g_dot = resolved / ".git"
    if g_dot.exists():
        try:
            gi = repo_state(str(resolved), kind="dir" if g_dot.is_dir() else "file", timeout=5.0)
            out["git"] = {
                "is_repo": True,
                "judged": bool(gi.get("judged")),
                "dirty": gi.get("dirty"),
                "unpushed": gi.get("unpushed"),
                "detail": str(gi.get("why") or "")[:120],
            }
        except Exception:  # noqa: BLE001
            out["git"] = {"is_repo": True, "judged": False, "dirty": None, "unpushed": None}

    # Tiny non-secret descriptor snippets (README / package.json / pyproject.toml).
    for fname in _CLUE_FILENAMES:
        if len(out["snippets"]) >= 2:
            break
        fp = resolved / fname
        if not fp.is_file() or is_link(fp) or is_sensitive(str(fp)):
            continue
        try:
            raw = fp.read_bytes()[:_SNIPPET_BYTES]
            if b"\x00" in raw:
                continue
            text = raw.decode("utf-8", errors="replace").strip()
            # Never capture lines containing secret-shaped tokens.
            if re.search(r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|BEGIN .*PRIVATE KEY)", text):
                continue
            if text:
                out["snippets"][fname] = text[:400]
        except OSError:
            continue

    return out


def detect_cross_tree_duplicates(trees: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Identify sibling/cross-drive overlapping directories by normalized basename + tail.

    Example: `D:/Data/backups` and `E:/Data/backups`, or
    `D:/Media-Archive` and `E:/Media-Archive`, or `C:/workspace/project` and `E:/workspace/project`.
    Returns `{path: [other_matching_paths]}`.
    """
    by_sig: dict[str, list[str]] = {}
    generic = {"data", "src", "lib", "bin", "tmp", "temp", "logs", "log", "cache", "config", "models", "docs"}
    for t in trees:
        p = _norm_path(t.get("path") or "")
        segs = [s for s in p.split("/") if s and not re.match(r"^[A-Za-z]:$", s)]
        if not segs:
            continue
        leaf = segs[-1].lower()
        tail2 = "/".join(segs[-2:]).lower() if len(segs) >= 2 else leaf
        sig = tail2 if (leaf in generic and len(segs) >= 2) else leaf
        if len(sig) < 4 or sig in generic:
            continue
        by_sig.setdefault(sig, []).append(p)

    dupes: dict[str, list[str]] = {}
    for _sig, paths in by_sig.items():
        uniq = sorted(set(paths))
        if len(uniq) < 2:
            continue
        # Only count as cross-tree duplicate if paths are not parent/child of each other.
        for p in uniq:
            others = [
                o for o in uniq
                if o != p and not o.startswith(p + "/") and not p.startswith(o + "/")
            ]
            if others:
                dupes[p] = others
    return dupes


def _heuristic_verdict(
    tree: dict[str, Any],
    ctx: dict[str, Any],
    *,
    duplicate_peers: list[str],
    active_mounts: set[str],
    now_ts: float,
) -> dict[str, Any]:
    """Deterministic context-aware semantic triage (always runs as the floor)."""
    path = _norm_path(tree.get("path") or "")
    norm_low = path.lower()
    size = int(tree.get("bytes") or 0)
    cls = str(tree.get("cls") or "unknown")
    refetch = bool(tree.get("refetchable"))
    mtime = tree.get("newest_mtime")
    age_days = round(max(0.0, (now_ts - float(mtime)) / 86400.0), 1) if mtime else None
    age_str = _human_age(age_days)
    size_str = _human_bytes(size)

    # Check active live container/service mounts first (protect live deploy roots!).
    is_active_mount = any(
        norm_low == m or norm_low.startswith(m + "/") or m.startswith(norm_low + "/")
        for m in active_mounts
    )
    if is_active_mount and cls != "backup":
        return {
            "semantic_entity": "active_deploy_root",
            "importance_score": 0.98,
            "noise_score": 0.05,
            "reclaimable_bytes": 0,
            "recommended_action": "keep",
            "human_report": (
                f"{path} ({size_str}) backs active live service mounts -- keep untouched"
                + (f" (overlaps with {', '.join(duplicate_peers[:2])}; check those before this)." if duplicate_peers else ".")
            ),
            "source": "heuristic+context",
        }

    if cls == "vm-disk" or "/wsl/" in norm_low or norm_low.endswith("/wsl"):
        return {
            "semantic_entity": "vm_virtual_disk",
            "importance_score": 0.95,
            "noise_score": 0.35,
            "reclaimable_bytes": int(size * 0.25),
            "recommended_action": "compact_vhdx",
            "human_report": (
                f"{path} ({size_str}) is a live VM/WSL virtual disk. Never delete -- "
                f"clean inside Linux first and run Optimize-VHD / sparseVhd compaction to reclaim slack."
            ),
            "source": "heuristic+context",
        }

    if _AGENT_DEBRIS_RE.search(norm_low):
        rec = "quarantine" if (age_days or 0) >= 7 else "prune_retention"
        return {
            "semantic_entity": "agent_session_debris",
            "importance_score": 0.25,
            "noise_score": 0.85,
            "reclaimable_bytes": int(size * 0.70),
            "recommended_action": rec,
            "human_report": (
                f"{path} ({size_str}, last touched {age_str} ago) is accumulated agent session/worktree/scratch state. "
                f"Prune expired sessions or reap clean worktrees to reclaim ~{_human_bytes(int(size * 0.70))}."
            ),
            "source": "heuristic+context",
        }

    if _DECOMMISSIONED_RE.search(norm_low):
        return {
            "semantic_entity": "decommissioned_service_data",
            "importance_score": 0.30,
            "noise_score": 0.85,
            "reclaimable_bytes": int(size * 0.85),
            "recommended_action": "archive_cold",
            "human_report": (
                f"{path} ({size_str}, last touched {age_str} ago) looks like legacy/decommissioned or offload staging data. "
                f"Verify nothing unique remains, then archive to cold storage or quarantine."
            ),
            "source": "heuristic+context",
        }

    if cls == "backup" or _BACKUP_RE.search(norm_low):
        dup_note = f" Overlaps with {', '.join(duplicate_peers[:2])}." if duplicate_peers else ""
        reclaim = int(size * 0.65) if size >= 50 * 1024**3 else int(size * 0.40)
        return {
            "semantic_entity": "redundant_backup_pile",
            "importance_score": 0.70,
            "noise_score": 0.75,
            "reclaimable_bytes": reclaim,
            "recommended_action": "prune_retention",
            "human_report": (
                f"{path} ({size_str}, last touched {age_str} ago) is a backup/archive tree with no active retention cap.{dup_note} "
                f"Keep latest verified snapshots and rotate older generations to reclaim ~{_human_bytes(reclaim)}."
            ),
            "source": "heuristic+context",
        }

    if cls in ("package-cache", "build-temp") or _STALE_ORPHAN_RE.search(norm_low):
        return {
            "semantic_entity": "package_or_build_cache" if cls in ("package-cache", "build-temp") else "orphan_temp_or_stale_file",
            "importance_score": 0.10,
            "noise_score": 0.92,
            "reclaimable_bytes": int(size * 0.90),
            "recommended_action": "quarantine",
            "human_report": (
                f"{path} ({size_str}, last touched {age_str} ago) is re-fetchable cache/build or orphan temp output. "
                f"Safe candidate for quarantine/purge."
            ),
            "source": "heuristic+context",
        }

    if cls == "model-weights":
        stale = (age_days or 0) >= 30
        reclaim = int(size * 0.80) if stale else 0
        return {
            "semantic_entity": "stale_model_cache" if stale else "active_workspace",
            "importance_score": 0.45 if stale else 0.85,
            "noise_score": 0.72 if stale else 0.15,
            "reclaimable_bytes": reclaim,
            "recommended_action": "archive_cold" if stale else "keep",
            "human_report": (
                f"{path} ({size_str}) holds model weights untouched for {age_str}. "
                + ("If mirrored in aitherkvcache/HF, quarantine or offload to reclaim space."
                   if stale else "Recently active weights -- keep unless superseded.")
            ),
            "source": "heuristic+context",
        }

    if cls == "service-state":
        return {
            "semantic_entity": "service_state_protected",
            "importance_score": 0.95,
            "noise_score": 0.05,
            "reclaimable_bytes": 0,
            "recommended_action": "keep",
            "human_report": f"{path} ({size_str}) holds live service/database state -- protected from auto-cleanup.",
            "source": "heuristic+context",
        }

    if duplicate_peers:
        return {
            "semantic_entity": "cross_drive_duplicate",
            "importance_score": 0.60,
            "noise_score": 0.78,
            "reclaimable_bytes": int(size * 0.50),
            "recommended_action": "deduplicate",
            "human_report": (
                f"{path} ({size_str}, last touched {age_str} ago) appears duplicated across drives "
                f"({', '.join(duplicate_peers[:2])}). Reconcile into one canonical drive."
            ),
            "source": "heuristic+context",
        }

    # Stale-but-important detector (the exact Discord scenario!).
    if age_days is not None and age_days >= 90:
        clues = ", ".join(ctx.get("subdirs", [])[:4] or [f["name"] for f in ctx.get("sample_files", [])[:3]])
        clue_txt = f" (contains: {clues})" if clues else ""
        return {
            "semantic_entity": "stale_important_archive",
            "importance_score": 0.72,
            "noise_score": 0.65,
            "reclaimable_bytes": int(size * 0.60),
            "recommended_action": "review_stale_important",
            "human_report": (
                f"{path} ({size_str}) seems potentially important{clue_txt}, "
                f"but it hasn't been touched in {age_str}. Confirm whether it belongs in cold archive or can be retired."
            ),
            "source": "heuristic+context",
        }

    if cls == "media":
        return {
            "semantic_entity": "cold_media_library",
            "importance_score": 0.65,
            "noise_score": 0.45,
            "reclaimable_bytes": int(size * 0.35),
            "recommended_action": "archive_cold",
            "human_report": (
                f"{path} ({size_str}, last touched {age_str} ago) is a large media/render tree. "
                f"Consider moving completed renders to cold storage or deduplicating intermediates."
            ),
            "source": "heuristic+context",
        }

    if ctx.get("git") and ctx["git"].get("is_repo"):
        dirty = ctx["git"].get("dirty")
        return {
            "semantic_entity": "active_workspace",
            "importance_score": 0.90 if dirty else 0.70,
            "noise_score": 0.15 if dirty else 0.30,
            "reclaimable_bytes": 0,
            "recommended_action": "keep" if dirty else "review",
            "human_report": (
                f"{path} ({size_str}) is a git repository "
                + ("with uncommitted changes -- keep." if dirty else f"(last touched {age_str} ago).")
            ),
            "source": "heuristic+context",
        }

    return {
        "semantic_entity": "unknown_review",
        "importance_score": 0.55,
        "noise_score": 0.45,
        "reclaimable_bytes": 0,
        "recommended_action": "review",
        "human_report": (
            f"{path} ({size_str}, {int(tree.get('files') or 0):,} files, last touched {age_str} ago) "
            f"needs semantic inspection -- classified as '{cls}' (refetchable={refetch})."
        ),
        "source": "heuristic+context",
    }


def make_openai_completer(
    base_url: str,
    model: str,
    *,
    api_key: str = "",
    timeout_s: float = 90.0,
    verify_ssl: bool = True,
) -> Callable[[str], str]:
    """Build a stdlib-only `complete(prompt) -> str` callable against any local
    OpenAI-compatible endpoint (MicroScheduler :8150, awzeal :8124/:8126, Ollama)."""
    endpoint = base_url.rstrip("/")
    if not endpoint.endswith("/chat/completions"):
        endpoint = f"{endpoint}/chat/completions"

    def _complete(prompt: str) -> str:
        payload = {
            "model": model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are Aither Storage Prospector, a forensic filesystem analyst. "
                        "Return ONLY valid JSON matching the requested schema. No markdown fences."
                    ),
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.1,
            "max_tokens": 2048,
            # Keep fast & deterministic on Qwen/Bonsai/DeepSeek local servers.
            "chat_template_kwargs": {"enable_thinking": False},
        }
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Priority": "interactive",
        }
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        ctx = None
        if endpoint.startswith("https://") and not verify_ssl:
            ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(req, timeout=timeout_s, context=ctx) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
        choices = body.get("choices") or []
        if not choices:
            return ""
        msg = choices[0].get("message") or {}
        return str(msg.get("content") or "")

    return _complete


_LLM_TRIAGE_PROMPT = """Analyze these filesystem directory trees and return a JSON array (one object per item, exact same `path` string).
Pick `semantic_entity` ONLY from: {entities}
Pick `recommended_action` ONLY from: {actions}
Each object MUST have keys:
  - path (exact string from input)
  - semantic_entity (from allowed list)
  - importance_score (float 0.0 to 1.0)
  - noise_score (float 0.0 to 1.0 -- high means bloat, redundancy, or stale clutter)
  - reclaimable_fraction (float 0.0 to 1.0 -- conservative share safely reclaimable/archivable)
  - recommended_action (from allowed list)
  - human_report (1-2 crisp, specific sentences explaining WHAT this data is, its staleness/duplication, and what the owner should do; e.g. "This looks like an old project/backup, untouched for 2.5 years...")

CRITICAL SAFETY RULES:
- Never recommend deleting active deploy roots, live container mounts, VM disks, or service-state databases.
- When something looks valuable/personal/project data AND is old (>90d), use `stale_important_archive` + `review_stale_important` and say plainly why it seems important yet stale.

ITEMS:
{items}
"""


def _extract_json_array(text: str) -> list[dict[str, Any]]:
    s = text.find("[")
    e = text.rfind("]")
    if s < 0 or e <= s:
        return []
    try:
        data = json.loads(text[s : e + 1])
    except json.JSONDecodeError:
        return []
    return [x for x in data if isinstance(x, dict)] if isinstance(data, list) else []


def _enrich_with_llm(
    records: list[dict[str, Any]],
    complete: Callable[[str], str],
    model_label: str,
    *,
    batch_size: int = 8,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    stats = {"llm_attempted": len(records), "llm_upgraded": 0, "llm_fallbacks": 0, "errors": []}
    out = [dict(r) for r in records]
    for i in range(0, len(out), max(1, batch_size)):
        chunk = out[i : i + batch_size]
        lines = []
        for r in chunk:
            ctx = r.get("context") or {}
            subdirs = ", ".join((ctx.get("subdirs") or [])[:6])
            samples = ", ".join(f["name"] for f in (ctx.get("sample_files") or [])[:5])
            snips = "; ".join(f"{k}: {v[:120]!r}" for k, v in (ctx.get("snippets") or {}).items())
            lines.append(
                f"- path={r['path']} size={_human_bytes(r['bytes'])} files={r['files']} "
                f"age={_human_age(r.get('age_days'))} heuristic={r['heuristic_cls']} "
                f"baseline={r['semantic_entity']} dupes={r.get('duplicate_hint') or 'none'} "
                f"subdirs=[{subdirs}] files_sample=[{samples}]"
                + (f" clues=[{snips}]" if snips else "")
            )
        prompt = _LLM_TRIAGE_PROMPT.format(
            entities=", ".join(SEMANTIC_ENTITIES),
            actions=", ".join(RECOMMENDED_ACTIONS),
            items="\n".join(lines),
        )
        try:
            raw = complete(prompt) or ""
        except Exception as exc:  # noqa: BLE001
            stats["llm_fallbacks"] += len(chunk)
            stats["errors"].append(f"{type(exc).__name__}: {str(exc)[:160]}")
            continue
        parsed = _extract_json_array(raw)
        by_path = {_norm_path(p.get("path") or ""): p for p in parsed}
        for r in chunk:
            v = by_path.get(_norm_path(r["path"]))
            if not v:
                stats["llm_fallbacks"] += 1
                continue
            ent = str(v.get("semantic_entity") or "")
            act = str(v.get("recommended_action") or "")
            report = str(v.get("human_report") or "").strip()
            if ent not in SEMANTIC_ENTITIES or act not in RECOMMENDED_ACTIONS or not report:
                stats["llm_fallbacks"] += 1
                continue
            # Hard floor: never downgrade an active_deploy_root or service_state_protected into deletion.
            if r["semantic_entity"] in ("active_deploy_root", "service_state_protected") and act in ("quarantine",):
                act = "keep"
            try:
                imp = max(0.0, min(1.0, float(v.get("importance_score", r["importance_score"]))))
                noise = max(0.0, min(1.0, float(v.get("noise_score", r["noise_score"]))))
                frac = max(0.0, min(1.0, float(v.get("reclaimable_fraction", 0.0))))
            except (TypeError, ValueError):
                stats["llm_fallbacks"] += 1
                continue
            r["semantic_entity"] = ent
            r["recommended_action"] = act
            r["importance_score"] = round(imp, 2)
            r["noise_score"] = round(noise, 2)
            r["reclaimable_bytes"] = int(r["bytes"] * frac) if act != "keep" else 0
            r["human_report"] = report[:500]
            r["source"] = f"llm:{model_label}"
            stats["llm_upgraded"] += 1
    return out, stats


def _load_latest_trees_from_catalog(
    catalog_path: str | Path,
    *,
    node: str | None = None,
    root: str | None = None,
    min_bytes: int = 100 * 1024**2,
    max_depth: int = 2,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Read newest snapshot per (node, root) from a catalog DB strictly read-only."""
    p = Path(catalog_path)
    if not p.is_file():
        return [], []
    con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        q = "SELECT id, node, root, taken_at, total_bytes, truncated FROM snapshots"
        params: list[Any] = []
        clauses = []
        if node:
            clauses.append("node = ?")
            params.append(node)
        if root:
            clauses.append("LOWER(REPLACE(root, '\\', '/')) LIKE LOWER(?)")
            params.append(_norm_path(root) + "%")
        if clauses:
            q += " WHERE " + " AND ".join(clauses)
        q += " ORDER BY id DESC"
        snaps_raw = [dict(r) for r in con.execute(q, params).fetchall()]
        # Deduplicate per normalized root within a single catalog DB so renamed node aliases
        # (e.g. old 'DESKTOP-EG38V5F' snapshots from months ago vs current 'local') never
        # double-count the same drive.
        latest_by_root: dict[str, dict[str, Any]] = {}
        for s in snaps_raw:
            rkey = _norm_path(s["root"]).lower()
            if rkey not in latest_by_root:
                latest_by_root[rkey] = s
        snapshots = list(latest_by_root.values())
        # Filter out retired/unmounted roots whose newest snapshot is >45 days older than
        # the freshest snapshot in the same catalog (ghost drives from prior layouts).
        def _parse_iso(ts: Any) -> float | None:
            if not ts:
                return None
            try:
                return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
            except ValueError:
                return None
        parsed_times = [t for s in snapshots if (t := _parse_iso(s.get("taken_at"))) is not None]
        newest_cat_ts = max(parsed_times) if parsed_times else None
        if newest_cat_ts is not None and not root:
            snapshots = [
                s for s in snapshots
                if (_parse_iso(s.get("taken_at")) or newest_cat_ts) >= (newest_cat_ts - 45 * 86400)
            ]
        trees: list[dict[str, Any]] = []
        for s in snapshots:
            rows = con.execute(
                """SELECT snapshot_id, path, depth, bytes, files, dirs, newest_mtime,
                          cls, refetchable, confidence, reason, source
                   FROM trees
                   WHERE snapshot_id = ? AND depth >= 1 AND depth <= ? AND bytes >= ?
                   ORDER BY bytes DESC""",
                (s["id"], int(max_depth), int(min_bytes)),
            ).fetchall()
            for r in rows:
                d = dict(r)
                d["node"] = s["node"]
                d["root"] = _norm_path(s["root"])
                d["path"] = _norm_path(d["path"])
                trees.append(d)
        return snapshots, trees
    finally:
        con.close()


def _dedupe_nested_candidates(trees: list[dict[str, Any]], top: int) -> list[dict[str, Any]]:
    """Pick top candidate trees without showing both a parent and its single dominant child
    when the child accounts for >90% of the parent (reduces noise in the report itself!)."""
    ordered = sorted(trees, key=lambda t: (-int(t.get("bytes") or 0), t.get("path") or ""))
    # Keep depth=2 children when a depth=1 wrapper is mostly one child (e.g. D:/AitherOS-Data -> D:/AitherOS-Data/backups).
    by_path = {_norm_path(t["path"]): t for t in ordered}
    children_of: dict[str, list[dict[str, Any]]] = {}
    for t in ordered:
        parent = _norm_path(str(Path(t["path"]).parent))
        if parent in by_path and parent != t["path"]:
            children_of.setdefault(parent, []).append(t)

    picked: list[dict[str, Any]] = []
    skipped_wrappers: set[str] = set()
    for p, kids in children_of.items():
        parent_bytes = int(by_path[p].get("bytes") or 0)
        if parent_bytes > 0 and sum(int(k.get("bytes") or 0) for k in kids) >= parent_bytes * 0.75:
            skipped_wrappers.add(p)

    for t in ordered:
        if t["path"] in skipped_wrappers:
            continue
        picked.append(t)
        if len(picked) >= top:
            break
    return picked


def persist_triage(db_path: str | Path, verdicts: list[dict[str, Any]]) -> int:
    """Persist semantic triage verdicts into `semantic_triage` table in *db_path*."""
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(p))
    try:
        con.executescript(_TRIAGE_SCHEMA)
        rows = [
            (
                v.get("snapshot_id"),
                v["node"],
                v["root"],
                v["path"],
                int(v.get("depth") or 1),
                int(v.get("bytes") or 0),
                int(v.get("files") or 0),
                v.get("age_days"),
                v.get("newest_mtime"),
                v.get("heuristic_cls"),
                1 if v.get("refetchable") else 0,
                v["semantic_entity"],
                float(v.get("importance_score") or 0.5),
                float(v.get("noise_score") or 0.5),
                int(v.get("reclaimable_bytes") or 0),
                v["recommended_action"],
                v.get("duplicate_hint"),
                v["human_report"],
                json.dumps(v.get("context") or {}, separators=(",", ":")),
                v["source"],
                v["triaged_at"],
            )
            for v in verdicts
        ]
        con.executemany(
            """INSERT INTO semantic_triage
               (snapshot_id, node, root, path, depth, bytes, files, age_days, newest_mtime,
                heuristic_cls, refetchable, semantic_entity, importance_score, noise_score,
                reclaimable_bytes, recommended_action, duplicate_hint, human_report,
                context_json, source, triaged_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            rows,
        )
        con.commit()
        return len(rows)
    finally:
        con.close()


def prospect_catalogs(
    catalog_paths: Iterable[str | Path],
    *,
    node: str | None = None,
    root: str | None = None,
    top: int = 30,
    min_gb: float = 1.0,
    max_depth: int = 2,
    inspect_fs: bool = True,
    active_mounts: Iterable[str] = (),
    complete: Callable[[str], str] | None = None,
    model_label: str = "local-llm",
    persist_to: str | Path | None = None,
) -> dict[str, Any]:
    """Run semantic prospecting across one or more `awstorage` catalog DBs."""
    now_ts = time.time()
    triaged_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    min_bytes = int(max(0.0, float(min_gb)) * (1024**3))
    mounts_norm = {_norm_path(m).lower() for m in active_mounts if m}

    all_snaps: list[dict[str, Any]] = []
    all_trees: list[dict[str, Any]] = []
    for cp in catalog_paths:
        snaps, trees = _load_latest_trees_from_catalog(
            cp, node=node, root=root, min_bytes=min_bytes, max_depth=max_depth
        )
        all_snaps.extend(snaps)
        all_trees.extend(trees)

    dupes_map = detect_cross_tree_duplicates(all_trees)
    candidates = _dedupe_nested_candidates(all_trees, top=int(top))
    guards = Guards()

    verdicts: list[dict[str, Any]] = []
    for t in candidates:
        ctx = inspect_tree_context(t["path"], guards=guards) if inspect_fs else {"accessible": False}
        peers = dupes_map.get(t["path"], [])
        base = _heuristic_verdict(t, ctx, duplicate_peers=peers, active_mounts=mounts_norm, now_ts=now_ts)
        mtime = t.get("newest_mtime")
        age_days = round(max(0.0, (now_ts - float(mtime)) / 86400.0), 1) if mtime else None
        verdicts.append({
            "snapshot_id": t.get("snapshot_id"),
            "node": t.get("node") or "local",
            "root": t.get("root") or "",
            "path": t["path"],
            "depth": int(t.get("depth") or 1),
            "bytes": int(t.get("bytes") or 0),
            "files": int(t.get("files") or 0),
            "age_days": age_days,
            "newest_mtime": mtime,
            "heuristic_cls": str(t.get("cls") or "unknown"),
            "refetchable": bool(t.get("refetchable")),
            "duplicate_hint": ", ".join(peers[:3]) if peers else None,
            "context": {
                "accessible": ctx.get("accessible"),
                "subdirs": (ctx.get("subdirs") or [])[:8],
                "extensions": ctx.get("extensions") or {},
                "stale_files": ctx.get("stale_files") or [],
                "git": ctx.get("git"),
            },
            "triaged_at": triaged_at,
            **base,
        })

    llm_stats: dict[str, Any] = {"llm_attempted": 0, "llm_upgraded": 0, "llm_fallbacks": 0, "errors": []}
    if complete is not None and verdicts:
        verdicts, llm_stats = _enrich_with_llm(verdicts, complete, model_label)

    # Rank actionable noise first, then stale-important, then keep.
    verdicts.sort(key=lambda v: (-int(v["reclaimable_bytes"]), -float(v["noise_score"]), -int(v["bytes"])))

    persisted = 0
    if persist_to is not None and verdicts:
        persisted = persist_triage(persist_to, verdicts)

    total_analyzed = sum(int(v["bytes"]) for v in verdicts)
    total_reclaimable = sum(int(v["reclaimable_bytes"]) for v in verdicts)
    stale_important = [v for v in verdicts if v["recommended_action"] == "review_stale_important"]
    high_noise = [v for v in verdicts if float(v["noise_score"]) >= 0.70 and v["recommended_action"] != "keep"]

    return {
        "ok": True,
        "triaged_at": triaged_at,
        "snapshots_scanned": len(all_snaps),
        "trees_considered": len(all_trees),
        "verdicts_count": len(verdicts),
        "total_analyzed_bytes": total_analyzed,
        "estimated_reclaimable_bytes": total_reclaimable,
        "high_noise_count": len(high_noise),
        "stale_important_count": len(stale_important),
        "persisted_rows": persisted,
        "llm": llm_stats,
        "verdicts": verdicts,
    }


def prospect_path(
    target_path: str | Path,
    *,
    node: str = "local",
    depth: int = 3,
    budget_s: float = 120.0,
    top: int = 25,
    min_gb: float = 0.05,
    complete: Callable[[str], str] | None = None,
    model_label: str = "local-llm",
    catalog_path: str | Path | None = None,
) -> dict[str, Any]:
    """One-command laptop/workstation mode: scan *target_path* and semantically triage it."""
    snap = scan(Path(target_path), max_depth=int(depth), time_budget_s=float(budget_s), node=node)
    classify_snapshot(snap)
    now_ts = time.time()
    triaged_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    min_bytes = int(max(0.0, float(min_gb)) * (1024**3))
    trees = [
        {**t, "node": node, "root": _norm_path(str(target_path)), "path": _norm_path(t["path"])}
        for t in snap.get("trees", [])
        if int(t.get("depth") or 0) >= 1 and int(t.get("bytes") or 0) >= min_bytes
    ]
    if not trees:
        trees = [
            {**t, "node": node, "root": _norm_path(str(target_path)), "path": _norm_path(t["path"])}
            for t in snap.get("trees", [])
            if int(t.get("depth") or 0) == 0 and int(t.get("bytes") or 0) >= min_bytes
        ]
    dupes_map = detect_cross_tree_duplicates(trees)
    candidates = _dedupe_nested_candidates(trees, top=int(top))
    guards = Guards()

    verdicts: list[dict[str, Any]] = []
    for t in candidates:
        ctx = inspect_tree_context(t["path"], guards=guards)
        peers = dupes_map.get(t["path"], [])
        base = _heuristic_verdict(t, ctx, duplicate_peers=peers, active_mounts=set(), now_ts=now_ts)
        mtime = t.get("newest_mtime")
        age_days = round(max(0.0, (now_ts - float(mtime)) / 86400.0), 1) if mtime else None
        verdicts.append({
            "snapshot_id": None,
            "node": node,
            "root": _norm_path(str(target_path)),
            "path": t["path"],
            "depth": int(t.get("depth") or 1),
            "bytes": int(t.get("bytes") or 0),
            "files": int(t.get("files") or 0),
            "age_days": age_days,
            "newest_mtime": mtime,
            "heuristic_cls": str(t.get("cls") or "unknown"),
            "refetchable": bool(t.get("refetchable")),
            "duplicate_hint": ", ".join(peers[:3]) if peers else None,
            "context": {
                "accessible": ctx.get("accessible"),
                "subdirs": (ctx.get("subdirs") or [])[:8],
                "extensions": ctx.get("extensions") or {},
                "stale_files": ctx.get("stale_files") or [],
                "git": ctx.get("git"),
            },
            "triaged_at": triaged_at,
            **base,
        })

    llm_stats: dict[str, Any] = {"llm_attempted": 0, "llm_upgraded": 0, "llm_fallbacks": 0, "errors": []}
    if complete is not None and verdicts:
        verdicts, llm_stats = _enrich_with_llm(verdicts, complete, model_label)

    verdicts.sort(key=lambda v: (-int(v["reclaimable_bytes"]), -float(v["noise_score"]), -int(v["bytes"])))

    persisted = 0
    if catalog_path is not None:
        cat = Catalog(Path(catalog_path))
        try:
            sid = cat.put_snapshot(snap)
        finally:
            cat.close()
        for v in verdicts:
            v["snapshot_id"] = sid
        persisted = persist_triage(catalog_path, verdicts)

    return {
        "ok": True,
        "triaged_at": triaged_at,
        "root": _norm_path(str(target_path)),
        "truncated": bool(snap.get("truncated")),
        "total_bytes": int(snap.get("total_bytes") or 0),
        "verdicts_count": len(verdicts),
        "estimated_reclaimable_bytes": sum(int(v["reclaimable_bytes"]) for v in verdicts),
        "persisted_rows": persisted,
        "llm": llm_stats,
        "verdicts": verdicts,
    }


def render_triage_markdown(report: Mapping[str, Any]) -> str:
    """Render a crisp, human-readable Markdown report grouped by actionability."""
    verdicts = list(report.get("verdicts") or [])
    reclaim_gb = float(report.get("estimated_reclaimable_bytes") or 0) / (1024**3)
    lines = [
        "# Aither Storage Prospector -- Semantic Triage Report",
        "",
        f"- **Generated:** `{report.get('triaged_at', '')}`",
        f"- **Directories triaged:** `{len(verdicts)}` | **Estimated reclaimable / archivable:** `{reclaim_gb:.1f} GB`",
        f"- **AI enrichment:** `{report.get('llm', {}).get('llm_upgraded', 0)}` LLM-upgraded, "
        f"`{report.get('llm', {}).get('llm_fallbacks', 0)}` fallback",
        "",
    ]

    groups = [
        ("High-Confidence Noise & Immediate Wins",
         lambda v: v["recommended_action"] in ("quarantine", "prune_retention", "deduplicate", "archive_cold") and float(v["noise_score"]) >= 0.65),
        ("Looks Important -- But Stale / Untouched",
         lambda v: v["recommended_action"] == "review_stale_important"),
        ("Virtual Disks & Compaction Candidates",
         lambda v: v["recommended_action"] == "compact_vhdx"),
        ("Active / Protected / Review",
         lambda v: True),
    ]
    used: set[str] = set()
    for heading, pred in groups:
        bucket = [v for v in verdicts if v["path"] not in used and pred(v)]
        if not bucket:
            continue
        lines.append(f"## {heading}")
        lines.append("")
        lines.append("| Path | Size | Age | Entity | Action | Est. Reclaim | Verdict |")
        lines.append("|---|---:|---:|---|---|---:|---|")
        for v in bucket:
            used.add(v["path"])
            lines.append(
                f"| `{v['path']}` | {_human_bytes(v['bytes'])} | {_human_age(v.get('age_days'))} | "
                f"`{v['semantic_entity']}` | `{v['recommended_action']}` | "
                f"{_human_bytes(v['reclaimable_bytes'])} | {v['human_report'].replace('|', '/')} |"
            )
        lines.append("")
    return "\n".join(lines)
