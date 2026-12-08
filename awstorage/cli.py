"""`awstorage` -- scan, inventory, diff, propose, apply.

    awstorage scan <root> [--depth 3] [--budget 300] [--catalog inv.db] [--json out.json]
    awstorage inventory --catalog inv.db [--snapshot ID] [--top 30] [--json]
    awstorage diff --catalog inv.db --root <root> [--node NAME] [--json]
    awstorage propose --catalog inv.db --snapshot ID [--policy policy.json] [--json]
    awstorage approve --catalog inv.db --proposal ID
    awstorage apply --catalog inv.db --proposal ID --root <root> [--yes]
    awstorage quarantine --root <root> [--purge-older-than 14 --yes]
    awstorage revert <quarantine-entry>
    awstorage graph --catalog inv.db --snapshot ID [--min-bytes N]
    awstorage push --catalog inv.db --node ID --gateway URL [--snapshot ID] [--bearer-file F]
    awstorage node-run --node ID --root ROOT [--root ROOT ...] [--gateway URL] [--once]
                       [--orders-only]
    awstorage hash <path...>
    awstorage whoami
    awstorage files scan <root>... | --all-volumes [--hash auto|none|full] [--node ID]
        (Windows NTFS: a repeat scan reads the USN change journal, not every file)
    awstorage files find <q> [--ext pdf] [--min-bytes N] [--newer DAYS] [--node ID]
                             [--local|--remote] [--json]
    awstorage files dupes [--min-bytes N] [--node ID] [--local|--remote] [--json]
    awstorage files tree [<path>] [--depth 2] [--node ID] [--local|--remote] [--json]
    awstorage files nodes [--json]
    awstorage files push [--node ID] [--gateway URL] [--bearer-file F] [--node-token]
    awstorage files sync                    (one scan + push pass, with a receipt)
    awstorage files schedule [--every-hours N]   (install the recurring sync)
    awstorage manage revert|shares ...           (python -m awstorage.manage)
    awstorage inventory publish [--kind files|hardware|software|services] [--keep N]
    awstorage inventory pull <node>... | --all [--key HEX] [--accept-key-change]
    awstorage inventory query tree|find|dupes [files args...] [--node ID]
    awstorage inventory query show <node> [--kind hardware|software|services] [--json]
    awstorage inventory nodes [--remote] [--kind K] | inventory enroll
        (signed per-node inventories in a private GitHub repo: awseal + awrtifact)
    awstorage sweep --rules agent-scratch,temp-toplevel [--policy F] [--yes]
                    [--harvest-to D] [--emergency-free-gb N] [--measure-cap-s S]
                    [--receipt PATH] [--json]
    awstorage audit verify [--audit-log PATH]
    awstorage harvest verify <shelf> | harvest publish <day-dir> --to <target>
    awstorage relocate plan --source <dir> [--source ...] --dest-drive <X:> [--json]
    awstorage relocate show <plan_id> | approve <plan_id> --i-am-the-owner
    awstorage relocate apply <plan_id> | apply-approved | status [--json]
    awstorage suggest PATH --reason R --by AGENT [--action A] [--evidence JSON]
    awstorage suggestions [--status S] | suggestion approve|reject|revert ID [--card F]
    awstorage apply-suggestions [--yes] | trust
    awstorage watch --floors C:=40,D:=60,E:=30 [--once] [--yes] [--receipt P]
    awstorage place --size 90GB [--from PATH] [--to D] [--floors ...]
    awstorage shelf prune --older-than 30d [--yes]
    awstorage --self-test            (also: python -m awstorage --self-test)

Exit 0 on success, 1 when a proposal is REFUSED (the refusal is the answer) or a
swept item failed (it is kept and reported), 2 when the command could not run or
could not judge at all (bad root, bad rule, missing catalog row).
Dry-run is the default everywhere destructive; `--yes` is the only way to act.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import time
from pathlib import Path

from . import __version__
from ._fs import ScanError, scan
from . import files as _files
from .catalog import Catalog
from .guards import Guards, load_topology
from .identity import list_volumes, whoami, whoami_source
from .classify import classify_snapshot
from .diff import diff_snapshots
from .graph import to_graph
from .node_run import run_loop
from .policy import (
    ApplyRefused,
    Proposal,
    apply,
    default_policy,
    list_quarantine,
    propose,
    purge_quarantine,
    revert,
)
from .remote import (
    DEFAULT_BEARER_FILE,
    GatewayClient,
    GatewayError,
    push_files,
    push_snapshot,
)
from .report import human, rank, render_table, summarize
from .sweep import LIVE_IDS_ENV


def _load_policy(path: str | None) -> dict:
    if not path:
        return default_policy()
    text = Path(path).read_text(encoding="utf-8")
    if path.endswith((".yaml", ".yml")):
        try:
            import yaml  # type: ignore  # optional extra
        except ImportError as exc:  # pragma: no cover - depends on the environment
            raise SystemExit("policy is YAML but pyyaml is not installed; use JSON or"
                             " `pip install awstorage[yaml]`") from exc
        return yaml.safe_load(text)
    return json.loads(text)


def _cmd_scan(a) -> int:
    try:
        snap = scan(Path(a.root), max_depth=a.depth, time_budget_s=a.budget,
                    top_files=a.top_files, node=a.node)
    except ScanError as exc:
        print(f"cannot scan: {exc}", file=sys.stderr)
        return 2
    classify_snapshot(snap)
    s = summarize(snap)
    print(f"{snap['node']} {snap['root']}: {human(s['total_bytes'])} in {s['files']} files, "
          f"{len(snap['trees'])} trees, {s['errors']} errors, {snap['elapsed_s']}s"
          + ("  [TRUNCATED by time budget -- totals are a floor]" if snap["truncated"] else ""))
    print(f"  re-fetchable: {human(s['refetchable_bytes'])}   keep: {human(s['keep_bytes'])}"
          f"   unclassified: {human(s['unclassified_bytes'])}")
    if a.json:
        Path(a.json).write_text(json.dumps(snap, indent=1), encoding="utf-8")
        print(f"  snapshot -> {a.json}")
    if a.catalog:
        cat = Catalog(a.catalog)
        sid = cat.put_snapshot(snap)
        print(f"  catalog {a.catalog}: snapshot id {sid}")
        cat.close()
    if not a.quiet:
        print(render_table(rank(snap), limit=a.top))
    return 0


def _get_snapshot(cat: Catalog, sid: int | None, node: str | None, root: str | None) -> dict | None:
    if sid is not None:
        return cat.get_snapshot(sid)
    rows = cat.list_snapshots(node=node, root=root, limit=1)
    return cat.get_snapshot(rows[0]["id"]) if rows else None


def _cmd_inventory(a) -> int:
    cat = Catalog(a.catalog)
    if a.snapshot is None and not a.root:
        tot = cat.totals()
        if a.json:
            print(json.dumps(tot, indent=1))
            return 0
        print(f"{len(tot['roots'])} root(s) on {len(tot['nodes'])} node(s): "
              f"{human(tot['total_bytes'])} total")
        for r in tot["roots"]:
            flag = "  [TRUNCATED]" if r["truncated"] else ""
            print(f"  {human(r['total_bytes']):>10}  {r['node']:<18} {r['root']}  "
                  f"({r['taken_at']}, snapshot {r['id']}){flag}")
        return 0
    snap = _get_snapshot(cat, a.snapshot, a.node, a.root)
    if not snap:
        print("no such snapshot", file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps({"summary": summarize(snap), "top": rank(snap, top=a.top)}, indent=1))
        return 0
    s = summarize(snap)
    print(f"{snap['node']} {snap['root']} @ {snap['taken_at']}: {human(s['total_bytes'])}"
          + ("  [TRUNCATED]" if s["truncated"] else ""))
    for cls, b in s["by_class"].items():
        print(f"  {human(b):>10}  {cls}")
    print(render_table(rank(snap), limit=a.top))
    return 0


def _cmd_diff(a) -> int:
    cat = Catalog(a.catalog)
    node = a.node or whoami()
    newer, older = cat.latest_pair(node, a.root.replace("\\", "/"))
    if a.against is not None:
        older = cat.get_snapshot(a.against)
    if not newer or not older:
        print("need two snapshots of this root to diff", file=sys.stderr)
        return 2
    d = diff_snapshots(older, newer, min_delta_bytes=a.min_delta)
    if a.json:
        print(json.dumps(d, indent=1))
        return 0
    s = d["summary"]
    print(f"{d['root']}: {human(s['root_before'])} -> {human(s['root_after'])} "
          f"({'+' if s['root_delta'] >= 0 else ''}{human(s['root_delta'])})"
          + ("  [one side TRUNCATED]" if s["either_truncated"] else ""))
    for label in ("grown", "added", "shrunk", "removed"):
        rows = d[label][:a.top]
        if rows:
            print(f"-- {label} ({len(d[label])})")
            for r in rows:
                sign = "+" if r["delta"] >= 0 else ""
                print(f"  {sign}{human(r['delta']):>10}  {r['path']}")
    return 0


def _cmd_propose(a) -> int:
    cat = Catalog(a.catalog)
    snap = cat.get_snapshot(a.snapshot)
    if not snap:
        print("no such snapshot", file=sys.stderr)
        return 2
    # Re-run the heuristic rules over the stored trees so a policy decision always
    # reflects the CURRENT rules (model verdicts, if any, are kept).
    classify_snapshot(snap)
    props = propose(snap, _load_policy(a.policy), snapshot_id=a.snapshot)
    ids = cat.put_proposals([p.to_dict() for p in props]) if props else []
    for p, pid in zip(props, ids):
        p.id = pid
    if a.json:
        print(json.dumps([p.to_dict() for p in props], indent=1))
        return 0
    if not props:
        print("no proposals: nothing matched the policy")
        return 0
    total = sum(p.bytes for p in props)
    auto = sum(p.bytes for p in props if p.auto)
    print(f"{len(props)} proposal(s), {human(total)} ({human(auto)} pre-approved by policy)")
    for p in props:
        tag = "AUTO " if p.auto else "ASK  "
        print(f"  #{p.id:<4} {tag} {p.action:<18} {human(p.bytes):>10}  {p.cls:<15} {p.path}")
    return 0


def _cmd_approve(a) -> int:
    cat = Catalog(a.catalog)
    if not cat.get_proposal(a.proposal):
        print("no such proposal", file=sys.stderr)
        return 2
    cat.set_status(a.proposal, "rejected" if a.reject else "approved", a.note)
    print(f"proposal {a.proposal}: {'rejected' if a.reject else 'approved'}")
    return 0


def _cmd_apply(a) -> int:
    cat = Catalog(a.catalog)
    row = cat.get_proposal(a.proposal)
    if not row:
        print("no such proposal", file=sys.stderr)
        return 2
    p = Proposal(**{k: v for k, v in row.items() if k in Proposal.__dataclass_fields__})
    try:
        r = apply(p, roots=[a.root], dry_run=not a.yes)
    except ApplyRefused as exc:
        cat.ledger(proposal_id=p.id, node=p.node, path=p.path, action=p.action,
                   outcome="refused", detail=str(exc))
        print(f"REFUSED: {exc}")
        return 1
    cat.ledger(proposal_id=p.id, node=p.node, path=p.path, action=p.action,
               outcome=r["outcome"], bytes_=r.get("bytes", 0), detail=r.get("detail"))
    if r["outcome"] == "applied":
        cat.set_status(p.id, "applied")
    print(f"{r['outcome']}: {p.action} {p.path} ({human(r.get('bytes', 0))}) -- {r.get('detail')}")
    if r["outcome"] == "dry-run":
        print("dry run. Re-run with --yes to act.")
    return 0


def _cmd_quarantine(a) -> int:
    entries = list_quarantine([a.root])
    if a.purge_older_than is not None:
        res = purge_quarantine([a.root], older_than_days=a.purge_older_than, dry_run=not a.yes)
        for r in res:
            print(f"{r['outcome']:<8} {human(r['bytes']):>10}  {r['entry']}  (from {r['origin']})")
        if not res:
            print("nothing old enough to purge")
        elif not a.yes:
            print("dry run. Re-run with --yes to purge.")
        return 0
    if not entries:
        print("quarantine is empty")
        return 0
    for e in entries:
        print(f"{human(e['bytes']):>10}  {e['age_days']:>5.1f}d  {e['entry']}  <- {e['origin']}")
    return 0


def _cmd_revert(a) -> int:
    try:
        dest = revert(Path(a.entry))
    except ApplyRefused as exc:
        print(f"REFUSED: {exc}")
        return 1
    print(f"restored -> {dest}")
    return 0


def _cmd_graph(a) -> int:
    cat = Catalog(a.catalog)
    snap = cat.get_snapshot(a.snapshot)
    if not snap:
        print("no such snapshot", file=sys.stderr)
        return 2
    print(json.dumps(to_graph(snap, min_bytes=a.min_bytes), indent=None))
    return 0


def _cmd_push(a) -> int:
    cat = Catalog(a.catalog)
    snap = _get_snapshot(cat, a.snapshot, a.node, a.root)
    if not snap:
        print("no such snapshot", file=sys.stderr)
        return 2
    node_id = a.node or snap.get("node") or whoami()
    try:
        client = GatewayClient(base_url=a.gateway,
                               bearer_file=Path(a.bearer_file) if a.bearer_file else None)
        client.connect()
        result = push_snapshot(client, node_id, snap)
    except GatewayError as exc:
        print(f"REFUSED: {exc}")
        return 1
    print(f"pushed {node_id}:{result['root']}: {result['entries_written']} entries "
          f"across {result['parts']} part(s)")
    return 0


def _cmd_node_run(a) -> int:
    collectors = [c.strip() for c in (a.collector or "").split(",") if c.strip()]
    return run_loop(
        once=a.once, node_id=a.node, roots=a.root, gateway=a.gateway,
        bearer_file=Path(a.bearer_file) if a.bearer_file else None,
        depth=a.depth, budget=a.budget, collectors=collectors, interval_s=a.interval,
        orders_only=a.orders_only,
    )


def _cmd_hash(a) -> int:
    rc = 0
    for raw in a.path:
        p = Path(raw)
        if not p.exists():
            print(f"{raw}: does not exist", file=sys.stderr)
            rc = 2
            continue
        h = hashlib.sha256()
        try:
            if p.is_file():
                with p.open("rb") as f:
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
            else:
                # Deterministic over the tree: relative path then content, in
                # sorted order, so the same tree hashes the same on any node.
                for sub in sorted(p.rglob("*")):
                    if not sub.is_file():
                        continue
                    rel = str(sub.relative_to(p)).replace("\\", "/")
                    h.update(rel.encode("utf-8"))
                    with sub.open("rb") as f:
                        for chunk in iter(lambda: f.read(1 << 20), b""):
                            h.update(chunk)
        except OSError as exc:
            print(f"{raw}: {type(exc).__name__}: {exc}", file=sys.stderr)
            rc = 2
            continue
        print(f"{h.hexdigest()}  {raw}")
    return rc


# -- files (the file index) ------------------------------------------------------

_REMOTE_TOOLS = {"search": "storage_files_search", "dupes": "storage_files_dupes",
                 "tree": "storage_files_tree"}


def _files_db(a):
    return _files.open_index(getattr(a, "index", None)
                             or _files.default_index_path(getattr(a, "catalog", None)))


def _progress(quiet: bool):
    if quiet:
        return None

    def tick(ev: dict) -> None:
        if ev.get("phase") == "walk":
            print(f"[files] walking {ev['root']}: {ev['files']} files, {human(ev['bytes'])}",
                  file=sys.stderr, flush=True)
        else:
            print(f"[files] hashing: {ev['hashed']} files, {human(ev['bytes_read'])} read",
                  file=sys.stderr, flush=True)
    return tick


def _all_volume_roots(g) -> list[str]:
    roots = []
    for v in list_volumes():
        if v.get("kind") not in ("fixed", "removable"):
            continue
        m = _files.norm_path(v["mount"])
        if g.is_never_dir(m):
            continue
        roots.append(m)
    return roots


def _cmd_whoami(a) -> int:
    node, src = whoami(), whoami_source()
    if a.json:
        print(json.dumps({"node": node, "source": src}))
    else:
        print(f"{node}  ({src})")
    return 0


def _cmd_files_scan(a) -> int:
    g = Guards(topology=load_topology(os.environ.get("AWSTORAGE_TOPOLOGY")))
    roots = list(a.root or [])
    if a.all_volumes:
        roots += _all_volume_roots(g)
    if not roots:
        print("cannot scan: name a root or pass --all-volumes", file=sys.stderr)
        return 2
    for r in roots:
        if not Path(r).is_dir():
            print(f"cannot scan: root is not a directory: {r}", file=sys.stderr)
            return 2
    node = a.node or whoami()
    db = _files_db(a)
    try:
        st = _files.scan_files(db, roots, node=node, hash_mode=a.hash, time_budget_s=a.budget,
                               min_hash_bytes=a.min_hash_bytes,
                               hash_budget_bytes=a.hash_budget_bytes,
                               exclude_dirs=(set(_files.DEFAULT_EXCLUDE_DIRS)
                                             | {e.lower() for e in a.exclude or []}),
                               guards=g, skip_never_dirs=a.all_volumes,
                               progress=_progress(a.quiet or a.json))
    finally:
        db.close()
    if a.json:
        print(json.dumps(st, indent=1))
        return 0
    print(f"{node}: {st['files_seen']} files in {len(st['roots'])} root(s) -- "
          f"{st['new']} new, {st['changed']} changed, {st['unchanged']} unchanged, "
          f"{st['removed']} removed, {st['errors']} errors, {st['elapsed_s']}s"
          + ("  [TRUNCATED -- nothing pruned]" if st["truncated"] else ""))
    for r in st["roots"]:
        if r.get("mode") == "usn":
            print(f"  {r['root']}: USN journal -- {r['usn_records']} records,"
                  f" {r['usn_dirs_relisted']} dirs re-read, {r['usn_subtrees_walked']}"
                  f" subtrees walked" + ("  [unresolved records: next scan walks in full]"
                                         if r.get("usn_walk_next") else ""))
        elif r.get("usn_fallback_reason") not in (None, "not_windows"):
            print(f"  {r['root']}: full walk (USN journal not used: {r['usn_fallback_reason']})")
    print(f"  hashed: {st['partial_hashed']} partial, {st['full_hashed']} full, "
          f"{human(st['bytes_read'])} read"
          + ("  [hash skipped: too little of the budget left]" if st.get("hash_skipped")
             else f"  [hash budget spent; {human(st['bytes_remaining'])} still unhashed]"
             if st["hash_truncated"] else ""))
    return 0


def _remote_wanted(a) -> bool:
    if getattr(a, "local", False):
        return False
    if getattr(a, "remote", False):
        return True
    bearer = Path(a.bearer_file) if getattr(a, "bearer_file", None) else DEFAULT_BEARER_FILE
    return bearer.is_file()


def _remote_call(a, what: str, params: dict) -> dict:
    """Genesis HTTP with the session bearer when AWSTORAGE_API names it (a tenant
    node), else the platform MCP gateway's storage_files_* tools."""
    params = {k: v for k, v in params.items() if v not in (None, "", 0)}
    api = os.environ.get("AWSTORAGE_API", "").rstrip("/")
    bearer = Path(a.bearer_file) if getattr(a, "bearer_file", None) else DEFAULT_BEARER_FILE
    if api:
        import urllib.parse  # noqa: PLC0415
        import urllib.request  # noqa: PLC0415

        from .remote import _ssl_context  # noqa: PLC0415

        url = f"{api}/files/{what}?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, headers={
            "Authorization": "Bearer " + bearer.read_text(encoding="utf-8").strip()})
        with urllib.request.urlopen(req, timeout=60, context=_ssl_context(url)) as resp:  # noqa: S310
            return json.loads(resp.read())
    client = GatewayClient(base_url=getattr(a, "gateway", None), bearer_file=bearer)
    client.connect()
    res = client.call_tool(_REMOTE_TOOLS[what], params)
    if isinstance(res, dict) and (res.get("error") or res.get("status") in (401, 403)):
        raise GatewayError(str(res.get("error") or res))
    return res if isinstance(res, dict) else {"raw": res}


def _pulled_index(a, db=None) -> Path | None:
    """A verified, pulled inventory that holds `--node` when this index does not
    (`awstorage inventory pull`). None without --node, with an explicit --index, or
    when no inventory for that node was pulled."""
    if not getattr(a, "node", None) or getattr(a, "index", None):
        return None
    if db is not None and db.execute(
            "SELECT 1 FROM roots WHERE tenant = ? AND node = ? LIMIT 1",
            (_files.PLATFORM_TENANT, a.node)).fetchone():
        return None
    try:
        from . import inventory as _inv  # noqa: PLC0415
        return _inv.cached_index(a.node)
    except Exception:  # noqa: BLE001 - no inventory plane is the same as no inventory
        return None


def _read(a, what: str, local_fn, remote_params: dict) -> dict | None:
    if _remote_wanted(a):
        try:
            return _remote_call(a, what, remote_params)
        except (GatewayError, OSError, ValueError) as exc:
            alt = _pulled_index(a)
            print(f"remote {what} failed: {exc} ("
                  + (f"answering from the pulled inventory {alt})" if alt else
                     "use --local to read this node's index)"), file=sys.stderr)
            if alt is None:
                return None
            a.index = str(alt)
    db = _files_db(a)
    source = None
    alt = _pulled_index(a, db)
    if alt is not None:
        db.close()
        db = _files.open_index(alt)
        source = f"inventory:{alt}"
    try:
        out = local_fn(db)
        if source:
            out["source"] = source
        out.update(_files.index_state(db, tenant=_files.PLATFORM_TENANT,
                                      nodes=[a.node] if a.node else None))
        return out
    finally:
        db.close()


def _empty_hint(res: dict) -> str:
    if not res.get("indexed_roots"):
        return "not indexed yet -- run: awstorage files scan <root>  (or --all-volumes)"
    if res.get("stale"):
        return "no match (the index is STALE: older than 48 h -- rescan)"
    return "no match"


def _cmd_files_find(a) -> int:
    try:
        res = _read(a, "search", lambda db: _files.search(
            db, a.q, nodes=a.node, ext=a.ext, min_bytes=a.min_bytes, newer_days=a.newer,
            limit=a.limit, cursor=a.cursor),
            {"q": a.q, "node": a.node, "ext": a.ext, "min_bytes": a.min_bytes,
             "newer_days": a.newer, "limit": a.limit, "cursor": a.cursor})
    except ValueError as exc:
        print(f"cannot search: {exc}", file=sys.stderr)
        return 2
    if res is None:
        return 2
    if a.json:
        print(json.dumps(res, indent=1))
        return 0
    for it in res.get("items", []):
        print(f"{human(it['bytes']):>10}  {it['node']:<14} {it['path']}")
    if res.get("next_cursor"):
        print(f"-- more: --cursor {res['next_cursor']}"
              + ("  (scan cap reached: partial)" if res.get("partial") else ""))
    elif not res.get("items"):
        print(_empty_hint(res))
    return 0


def _cmd_files_dupes(a) -> int:
    try:
        res = _read(a, "dupes", lambda db: _files.dupes(
            db, nodes=a.node, min_bytes=a.min_bytes, limit=a.limit, cursor=a.cursor),
            {"node": a.node, "min_bytes": a.min_bytes, "limit": a.limit, "cursor": a.cursor})
    except ValueError as exc:
        print(f"cannot list dupes: {exc}", file=sys.stderr)
        return 2
    if res is None:
        return 2
    if a.json:
        print(json.dumps(res, indent=1))
        return 0
    groups = res.get("groups", [])
    print(f"{len(groups)} group(s) shown; {human(res.get('total_wasted_bytes', 0))} wasted in"
          " all duplicate groups" + ("" if a.node else " (confirmed hashes only)"))
    for g in groups:
        print(f"  {human(g['wasted_bytes']):>10} wasted ({human(g['actionable_bytes'])}"
              f" actionable)  {g['count']} x {human(g['bytes'])}  sha256 {g['sha256'][:12]}")
        for p in g["paths"]:
            print(f"      {p['node']}:{p['path']}")
        if g.get("paths_truncated"):
            print("      ...")
    if res.get("next_cursor"):
        print(f"-- more: --cursor {res['next_cursor']}")
    elif not groups:
        print(_empty_hint(res))
    return 0


def _show_tree(children: list, indent: int) -> None:
    for c in children:
        mark = "/" if c["kind"] in ("dir", "root") else ""
        print(f"{human(c['bytes']):>10}  {c['files']:>8}  {'  ' * indent}{c['name']}{mark}")
        _show_tree(c.get("children") or [], indent + 1)


def _cmd_files_tree(a) -> int:
    node = a.node or whoami()
    try:
        res = _read(a, "tree", lambda db: _files.tree(
            db, node, a.path, depth=a.depth, limit=a.limit, cursor=a.cursor),
            {"node": node, "path": a.path, "depth": a.depth, "limit": a.limit,
             "cursor": a.cursor})
    except ValueError as exc:
        print(f"cannot read tree: {exc}", file=sys.stderr)
        return 2
    if res is None:
        return 2
    if a.json:
        print(json.dumps(res, indent=1))
        return 0
    print(f"{node}:{res.get('path') or '(roots)'}")
    _show_tree(res.get("children", []), 0)
    if res.get("next_cursor"):
        print(f"-- more: --cursor {res['next_cursor']}")
    elif not res.get("children"):
        print("  " + _empty_hint(res))
    return 0


def _cmd_files_forget(a) -> int:
    node = a.node or whoami()
    db = _files_db(a)
    try:
        db.execute("PRAGMA busy_timeout = 60000")
        out = _files.forget_prefix(db, a.prefix, node=node)
    finally:
        db.close()
    if a.json:
        print(json.dumps(out, indent=1))
    else:
        print(f"forgot {out['files']} files ({out['bytes'] / 2**30:.1f} GiB indexed), "
              f"{out['dirs']} dirs, {out['tombstones']} tombstones under {out['prefix']} "
              f"on node {node}")
    return 0


def _cmd_files_nodes(a) -> int:
    db = _files_db(a)
    try:
        st = _files.nodes_status(db, tenant=_files.PLATFORM_TENANT)
    finally:
        db.close()
    if a.json:
        print(json.dumps({"nodes": st}, indent=1))
        return 0
    for n in st:
        print(f"{n['node']}{'  [STALE]' if n['stale'] else ''}  last push: "
              f"{n['last_push_at'] or 'never'}")
        for r in n["roots"]:
            print(f"  {human(r['bytes']):>10} {r['files']:>9} files  {r['root']}  "
                  f"(scanned {r['scanned_at']}, {r['hashed_pct'] or 0}% hashed"
                  + (", TRUNCATED" if r["truncated"] else "") + ")")
    if not st:
        print("not indexed yet -- run: awstorage files scan <root>  (or --all-volumes)")
    return 0


def _push_via_node_token(a) -> bool:
    """The transport: the device's OWN enrolment token straight to the public API when
    asked (--node-token / --api), or when this machine has no gateway route at all (no
    --gateway, no AWSTORAGE_GATEWAY, no session bearer) -- i.e. every remote device. The
    platform host keeps its loopback gateway push unchanged."""
    if getattr(a, "node_token", False) or getattr(a, "api", None):
        return True
    if a.gateway or a.bearer_file or os.environ.get("AWSTORAGE_GATEWAY"):
        return False
    from .remote import DEFAULT_BEARER_FILE  # noqa: PLC0415
    return not DEFAULT_BEARER_FILE.is_file()


def _cmd_files_push(a) -> int:
    from .remote import NodeTokenClient, load_node_credential  # noqa: PLC0415

    try:
        if _push_via_node_token(a):
            cred = load_node_credential()
            if a.node and a.node != cred["node_id"]:
                raise GatewayError(f"this device enrolled as {cred['node_id']!r}; its"
                                   f" credential cannot push for {a.node!r}")
            node = cred["node_id"]
            client = NodeTokenClient(node, cred["token"], base_url=a.api)
        else:
            node = a.node or whoami()
            client = GatewayClient(base_url=a.gateway,
                                   bearer_file=Path(a.bearer_file) if a.bearer_file else None)
    except GatewayError as exc:
        print(f"REFUSED: {exc}")
        return 1
    db = _files_db(a)
    try:
        client.connect()
        res = push_files(client, db, node, volumes=list_volumes(), roots=a.root or None)
    except GatewayError as exc:
        print(f"REFUSED: {exc}")
        return 1
    finally:
        db.close()
    if a.json:
        print(json.dumps(res, indent=1))
        return 0
    for r in res["roots"]:
        kind = "full resync" if r["resync"] else f"delta since seq {r['since_seq']}"
        print(f"pushed {node}:{r['root']} ({kind}): {r['written']} written, "
              f"{r['unchanged']} unchanged, {r['rejected']} rejected, {r['pruned']} pruned "
              f"in {r['parts']} part(s)" + (f"  [job {r['job_id']}]" if r["job_id"] else ""))
    return 0


def _cmd_files_sync(a) -> int:
    from . import autoindex  # noqa: PLC0415

    cfg = autoindex.load_config(Path(a.config) if a.config else None)
    if a.index_dir:
        cfg["index_dir"] = a.index_dir
    rec = autoindex.run_pass(cfg)
    print(json.dumps(rec, indent=1) if a.json else
          (f"file index ok: {rec['node']} -> {rec['index_dir']}" if rec["exit_code"] == 0
           else f"file index FAILED at {rec['failed_step']} for {rec['node']}:"
                f" {rec['error']}"))
    return int(rec["exit_code"])


def _cmd_files_schedule(a) -> int:
    from . import autoindex  # noqa: PLC0415

    out = autoindex.schedule(every_hours=a.every_hours, index_dir=a.index_dir, api=a.api)
    if a.json:
        print(json.dumps(out, indent=1))
    elif out.get("ok"):
        print(f"file index scheduled ({out['scheduler']}, every {out['every_hours']}h) for"
              f" node {out['node']} -> {out['index_dir']} ({out['index_dir_reason']})")
    else:
        print(f"file index NOT scheduled: {out.get('detail')}")
    return 0 if out.get("ok") else 1


def _cmd_files_help(a) -> int:
    a.files_parser.print_help()
    return 2


def _cmd_manage(a) -> int:
    return _run_manage(list(a.rest or []))


def _run_manage(rest: list[str]) -> int:
    """`awstorage manage ...` -> `python -m awstorage.manage` (revert|shares), with
    the catalog defaulted the way every other verb defaults it. Dispatched before
    argparse (a REMAINDER after a subparser drops a leading `--flag`)."""
    try:
        from .manage import main as manage_main  # noqa: PLC0415
    except ImportError as exc:
        print("awstorage manage: this awstorage has no manage plane (awstorage.manage);"
              f" upgrade the package ({exc})", file=sys.stderr)
        return 2
    if rest[:1] == ["--"]:
        rest = rest[1:]
    if "--db" not in rest:
        rest = ["--db", str(_files.default_catalog_path())] + rest
    return int(manage_main(rest) or 0)


def _add_read_flags(p) -> None:
    p.add_argument("--local", action="store_true", help="read this node's own index")
    p.add_argument("--remote", action="store_true",
                   help="read the fleet index (default when a session bearer exists)")
    p.add_argument("--gateway")
    p.add_argument("--bearer-file")


def _add_files_parser(sub) -> None:
    f = sub.add_parser("files", help="the file index: scan, find, dupes, tree, nodes, push")
    f.set_defaults(fn=_cmd_files_help, files_parser=f)
    fsub = f.add_subparsers(dest="files_cmd")

    def common(p, node_help: str = "node id (default: awstorage whoami)") -> None:
        p.add_argument("--catalog", help="catalog db; files.db is its sibling (default:"
                                         " $AWSTORAGE_CATALOG or ~/.aither/awstorage/)")
        p.add_argument("--index", help="files.db path (default: next to the catalog)")
        p.add_argument("--node", help=node_help)
        p.add_argument("--json", action="store_true")

    s = fsub.add_parser("scan", help="index every file under the roots (incremental)")
    s.add_argument("root", nargs="*")
    s.add_argument("--all-volumes", action="store_true",
                   help="every fixed volume, minus the never/constitution roots")
    s.add_argument("--hash", choices=_files.HASH_MODES, default="auto",
                   help="auto: only files that could be duplicates (default)")
    s.add_argument("--budget", type=float, default=3600.0, help="seconds for walk + hash")
    s.add_argument("--hash-budget-bytes", type=int, default=_files.DEFAULT_HASH_BUDGET_BYTES)
    s.add_argument("--min-hash-bytes", type=int, default=_files.DEFAULT_MIN_HASH_BYTES)
    s.add_argument("--exclude", action="append", help="extra directory name to skip")
    s.add_argument("--quiet", action="store_true", help="no progress on stderr")
    common(s)
    s.set_defaults(fn=_cmd_files_scan)

    fi = fsub.add_parser("find", help="search file names (every word, substring)")
    fi.add_argument("q", nargs="?", default="")
    fi.add_argument("--ext")
    fi.add_argument("--min-bytes", type=int)
    fi.add_argument("--newer", type=float, metavar="DAYS")
    fi.add_argument("--limit", type=int, default=50)
    fi.add_argument("--cursor")
    common(fi, "only this node (default: every node in scope)")
    _add_read_flags(fi)
    fi.set_defaults(fn=_cmd_files_find)

    d = fsub.add_parser("dupes", help="groups of byte-identical files, biggest waste first")
    d.add_argument("--min-bytes", type=int, default=_files.DEFAULT_MIN_DUPE_BYTES)
    d.add_argument("--limit", type=int, default=50)
    d.add_argument("--cursor")
    common(d, "only this node (default: every node in scope)")
    _add_read_flags(d)
    d.set_defaults(fn=_cmd_files_dupes)

    t = fsub.add_parser("tree", help="sizes under a path, from the index")
    t.add_argument("path", nargs="?", default="")
    t.add_argument("--depth", type=int, default=1)
    t.add_argument("--limit", type=int, default=200)
    t.add_argument("--cursor")
    common(t)
    _add_read_flags(t)
    t.set_defaults(fn=_cmd_files_tree)

    fg = fsub.add_parser("forget", help="drop a subtree from the index, writing no tombstones")
    fg.add_argument("prefix", help="directory whose rows to drop, e.g. D:/wt")
    common(fg)
    fg.set_defaults(fn=_cmd_files_forget)

    n = fsub.add_parser("nodes", help="what this index holds: roots, freshness, volumes")
    common(n)
    n.set_defaults(fn=_cmd_files_nodes)

    p = fsub.add_parser("push", help="push this node's index to Genesis (delta, chunked)")
    p.add_argument("--gateway")
    p.add_argument("--bearer-file")
    p.add_argument("--node-token", action="store_true",
                   help="push with this device's enrolment token to the public API (the"
                        " default when there is no gateway route)")
    p.add_argument("--api", help="public API base for --node-token (default:"
                                 " $AWSTORAGE_API or https://api.aitherium.com)")
    p.add_argument("--root", action="append", help="only this indexed root (repeatable)")
    common(p)
    p.set_defaults(fn=_cmd_files_push)

    sy = fsub.add_parser("sync", help="one scheduled pass: scan every volume, push, receipt")
    sy.add_argument("--config", help="default: ~/.aither/awstorage-autoindex.json")
    sy.add_argument("--index-dir")
    sy.add_argument("--json", action="store_true")
    sy.set_defaults(fn=_cmd_files_sync)

    sc = fsub.add_parser("schedule", help="install the recurring sync (awrise, else the"
                                          " OS scheduler) -- enrolment runs this")
    sc.add_argument("--every-hours", type=int, default=6)
    sc.add_argument("--index-dir", help="default: off the system drive when it is low")
    sc.add_argument("--api")
    sc.add_argument("--json", action="store_true")
    sc.set_defaults(fn=_cmd_files_schedule)

#: `awstorage inventory <verb>` routes to inventory.py; any other `inventory` is the
#: snapshot view below.
_INVENTORY_VERBS = ("publish", "pull", "query", "nodes", "enroll")

_AITHER = Path.home() / ".aither"


def _cmd_sweep(a) -> int:
    from .integrations import default_audit_log
    from .sweep import sweep

    policy = None
    if a.policy:
        try:
            policy = _load_policy(a.policy)
        except (OSError, ValueError) as exc:
            # Judged, not crashed: sweep() exits 2 on it WITH a receipt written.
            policy = {"_error": f"cannot load policy {a.policy}: {exc}"}
    names = [n for n in (a.rules or "").split(",") if n.strip()]
    rec = sweep(
        names, policy=policy, dry_run=not a.yes, harvest_to=a.harvest_to,
        harvest_offdrive=a.harvest_offdrive, emergency_free_gb=a.emergency_free_gb,
        receipt=a.receipt, catalog=None if a.no_catalog else a.catalog,
        live_ids_file=a.live_ids,
        audit_log=None if a.no_audit else (a.audit_log or default_audit_log()),
        require_audit=a.require_audit, seal_key=a.seal_key, seal=not a.no_seal,
        publish_to=a.publish_to,
        land_to_awm=a.land_to_awm, awm_db=a.awm_db, snapshot_store=a.snapshot_store,
        time_budget_s=a.time_budget or None,
        measure_cap_s=None if a.measure_cap_s < 0 else a.measure_cap_s,
        floors=a.floors,
    )
    if a.json:
        print(json.dumps(rec, indent=1, sort_keys=True, default=str))
        return int(rec["exit_code"])
    for e in rec["emergency"]:
        print(e["message"])
    mode = "DRY RUN (plan)" if rec["dry_run"] else "SWEEP"
    if rec.get("truncated"):
        mode += " [TRUNCATED by --time-budget]"
    print(f"{mode}: rules {', '.join(r['name'] for r in rec['rules']) or '-'}; "
          f"{rec['items_seen']} seen, {rec['items_eligible']} eligible, "
          f"{rec['kept_fresh']} fresh, {len(rec['skipped_live'])} live, "
          f"{len(rec.get('busy') or rec['skipped_busy'])} busy")
    for it in rec["items"]:
        hv = it.get("harvest") or {}
        extra = ""
        if hv:
            extra = f"  harvest {hv.get('files', 0)} file(s)/{human(hv.get('bytes', 0))}"
            if hv.get("withheld"):
                extra += f", withheld {hv['withheld']}"
        size = "capped" if it.get("capped") else human(it.get("bytes", 0))
        print(f"  {it['outcome']:<12} {size:>10}  "
              f"{it.get('age_h', 0):>7.1f}h  {it['path']}{extra}  -- {it['reason']}")
    for q in rec["purged"]:
        print(f"  {'purge ' + q['outcome']:<12} {human(q['bytes']):>10}  {q['entry']}")
    print(f"removed {rec['items_removed']} item(s): freed {human(rec['bytes_freed'])}, "
          f"quarantined {human(rec['bytes_quarantined'])}, harvested "
          f"{rec['files_harvested']} file(s) / {human(rec['bytes_harvested'])}"
          + (f", withheld {rec['withheld_secret']} (secret pattern)"
             if rec["withheld_secret"] else ""))
    if rec.get("emergency_deleted") or rec.get("bytes_purged"):
        print(f"  freed by: purge {human(rec.get('bytes_purged', 0))}, emergency delete "
              f"{rec.get('emergency_deleted', 0)} item(s) / "
              f"{human(rec.get('bytes_emergency_deleted', 0))}")
    for c in rec.get("capped", []):
        print(f"  capped measure ({c['verdict']}): {c['path']} -- saw {c['files_seen']} "
              f"file(s)/{human(c['bytes_seen'])} + {c['sample_files']} sampled")
    for k, v in rec["free_before"].items():
        after = rec["free_after"].get(k)
        print(f"  free {k}: {human(v)} -> {human(after) if after is not None else '?'}")
    for n in rec["notes"]:
        print(f"  note: {n}")
    for w in rec["warnings"]:
        print(f"  warning: {w}")
    for h in rec.get("harvest_skipped", []):
        print(f"  harvest-skipped: {h['path']} -- {h['why']}")
    for g in rec.get("skipped_git", []):
        print(f"  skipped-git: {g['path']} -- {g['why']}")
    for e in rec["errors"]:
        print(f"  FAILED: {e}", file=sys.stderr)
    for e in rec["could_not_judge"]:
        print(f"  COULD NOT JUDGE: {e}", file=sys.stderr)
    if rec["dry_run"] and rec["exit_code"] == 0:
        print("dry run. Re-run with --yes to act.")
    if a.receipt:
        print(f"receipt -> {a.receipt}")
    return int(rec["exit_code"])


def _cmd_audit(a) -> int:
    from .integrations import audit_verify, default_audit_log

    r = audit_verify(a.audit_log or default_audit_log())
    if a.json:
        print(json.dumps(r, indent=1))
    elif not r["available"]:
        print(f"could not judge: {r['reason']}")
    else:
        print(f"{'ok' if r['ok'] else 'BROKEN'}: {r['count']} record(s)")
        for prob in r.get("problems", []):
            print(f"  {prob}")
    if not r["available"]:
        return 2
    return 0 if r["ok"] else 1


def _cmd_harvest(a) -> int:
    from .integrations import publish_day, verify_shelf

    if a.harvest_cmd == "verify":
        r = verify_shelf(Path(a.shelf), expect_key=a.expect_key)
        if a.json:
            print(json.dumps(r, indent=1))
        elif not r["available"]:
            print(f"could not judge: {r['reason']}")
        else:
            c = r["counts"]
            print(f"{c['sealed']} sealed, {c['tampered']} tampered, {c['missing']} unsealed")
            for it in r["items"]:
                if it["status"] != "sealed":
                    print(f"  {it['status'].upper():<9} {it['dir']}")
        if not r["available"]:
            return 2
        return 0 if r["ok"] else 1
    r = publish_day(Path(a.day_dir), Path(a.to), seal_key=a.seal_key)
    if a.json:
        print(json.dumps(r, indent=1))
    elif r["ok"]:
        print(f"published {r['name']} ({human(r['size'])}, sha256 {r['digest'][:16]}...)"
              f" -> {r['manifest']}")
    else:
        print(f"{'could not publish' if r['available'] else 'unavailable'}: {r['reason']}")
    if not r["available"]:
        return 2
    return 0 if r["ok"] else 1


def _print_plan(plan: dict) -> None:
    print(f"plan {plan['plan_id']} ({plan['created_at']}): "
          + ("OK -- approvable" if plan["ok"] else "REFUSED -- cannot be approved"))
    for m in plan["moves"]:
        ev = m["evidence"]
        print(f"  {m['id']} {m['source']} -> {m['dest']}  {human(m['bytes'])} in"
              f" {m['files']} files, cold {ev['cold_days']}d, handles"
              f" {ev['open_handles'] if ev['open_handles'] is not None else '?'}, mounted"
              f" {ev['container_mounted'] if ev['container_mounted'] is not None else '?'},"
              f" link {m['link']}")
    for d, p in plan["projection"].items():
        print(f"  {d} free {p['free_before_gb']} -> {p['free_after_gb']} GB"
              f" (floor {p['floor_gb']:g})  {'ok' if p['ok'] else 'BELOW FLOOR'}")
    for r in plan["refusals"]:
        print(f"  REFUSED {r}")


def _print_result(r: dict) -> None:
    print(f"{r['plan_id']}: {r['outcome']}" + (f" -- {r['reason']}" if r.get("reason") else "")
          + (f" ({r['note']})" if r.get("note") else ""))
    for m in r.get("moves") or []:
        bad = [n["channel"] for n in m.get("notifications") or [] if not n.get("ok")]
        print(f"  {m['id']} {m['outcome']}: {m['source']} -> {m['dest']}"
              f" ({human(m.get('bytes') or 0)})"
              + (f" -- {m['reason']}" if m.get("reason") else "")
              + (f"  [not posted: {', '.join(bad)}]" if bad else "")
              + (f"  [ledger: {m['ledger_error']}]" if m.get("ledger_error") else ""))


def _read_mounts(path: str | None) -> list[str] | None:
    """--mounts-file: a JSON list of host paths, or one per line."""
    if not path:
        return None
    text = Path(path).read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except ValueError:
        return [ln.strip() for ln in text.splitlines() if ln.strip()]
    return [str(x) for x in data]


def _cmd_relocate(a) -> int:
    from . import relocate as rl

    try:
        if a.relocate_cmd == "plan":
            topo, floors, where = rl.load_relocate_topology(a.topology)
            plan = rl.plan_relocation(
                a.source, a.dest_drive, floors, rl.default_free_space,
                dest_root=a.dest_root, topology=topo, mounts=_read_mounts(a.mounts_file),
                handles_fn=None if a.no_handle_probe else rl.open_handles,
                cold_min_days=a.cold_days, link="none" if a.no_link else "junction")
            path = rl.save_plan(plan)
            if a.json:
                print(json.dumps(plan, indent=1))
            else:
                _print_plan(plan)
                print(f"  floors: {where}\n  plan -> {path}")
            return 0 if plan["ok"] else 1
        if a.relocate_cmd == "show":
            plan = rl.load_plan(a.plan_id)
            if a.json:
                print(json.dumps(plan, indent=1))
            else:
                _print_plan(plan)
                appr = rl.load_approval(a.plan_id)
                res = rl.load_result(a.plan_id)
                by = f"{appr['approved_by']} via {appr['via']}" if appr else "no"
                print(f"  approved: {by}   result: {res['outcome'] if res else 'none'}")
            return 0
        if a.relocate_cmd == "approve":
            if not a.i_am_the_owner:
                print("awstorage relocate approve: refused -- pass --i-am-the-owner (only the"
                      " owner approves from a shell; everyone else answers the decision"
                      " card)", file=sys.stderr)
                return 1
            who = os.environ.get("USERNAME") or os.environ.get("USER") or "owner"
            rec = rl.approve_plan(a.plan_id, approved_by=who, via="cli --i-am-the-owner",
                                  note=a.note)
            print(f"approved {a.plan_id} as {rec['approved_by']} (digest"
                  f" {rec['plan_sha256'][:12]})")
            return 0
        if a.relocate_cmd == "apply":
            r = rl.apply_plan(rl.load_plan(a.plan_id), catalog=a.catalog)
            if a.json:
                print(json.dumps(r, indent=1))
            else:
                _print_result(r)
            return int(r["exit_code"])
        if a.relocate_cmd == "apply-approved":
            out = rl.apply_approved(catalog=a.catalog)
            if a.json:
                print(json.dumps(out, indent=1))
            elif out["skipped"]:
                print(f"skipped: {out['skipped']}")
            elif not out["results"]:
                print("nothing approved and pending")
            else:
                for r in out["results"]:
                    _print_result(r)
            return int(out["exit_code"])
        st = rl.status()
        if a.json:
            print(json.dumps(st, indent=1))
        else:
            print(f"{st['dir']}" + ("  [maintenance marker present]" if st["maintenance"]
                                    else ""))
            for p in st["plans"]:
                print(f"  {p['plan_id']:<32} {p.get('state', 'error'):<18}"
                      f" {human(p.get('bytes') or 0):>10}  {p.get('moves', 0)} move(s)"
                      + (f"  {p['error']}" if p.get("error") else ""))
        return 0
    except rl.RelocateRefusedError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    except rl.RelocateError as exc:
        print(f"could not run: {exc}", file=sys.stderr)
        return 2


def _add_relocate_parser(sub) -> None:
    rp = sub.add_parser("relocate", help="move cold trees between drives, planned against"
                                         " every drive's floor (plan/show/approve/apply)")
    rsub = rp.add_subparsers(dest="relocate_cmd", required=True)
    pl = rsub.add_parser("plan", help="measure sources and project every drive's floor")
    pl.add_argument("--source", action="append", required=True, help="repeatable")
    pl.add_argument("--dest-drive", required=True, help="e.g. E:")
    pl.add_argument("--dest-root", help="default: same path on the destination drive")
    pl.add_argument("--topology", help="storage-topology.yaml (default: $AWSTORAGE_TOPOLOGY"
                                       " or the nearest checkout's)")
    pl.add_argument("--mounts-file", help="host paths containers bind (JSON list or lines)")
    pl.add_argument("--cold-days", type=float, default=14.0,
                    help="refuse a tree modified more recently than this (default 14)")
    pl.add_argument("--no-handle-probe", action="store_true",
                    help="skip the psutil open-handle probe (evidence becomes null)")
    pl.add_argument("--no-link", action="store_true", help="do not junction the old path")
    pl.add_argument("--json", action="store_true")
    sh = rsub.add_parser("show", help="print a stored plan")
    sh.add_argument("plan_id")
    sh.add_argument("--json", action="store_true")
    apv = rsub.add_parser("approve", help="the OWNER approves a plan from a shell")
    apv.add_argument("plan_id")
    apv.add_argument("--i-am-the-owner", action="store_true")
    apv.add_argument("--note")
    cat_default = str(_AITHER / "awstorage" / "catalog.db")
    ay = rsub.add_parser("apply", help="execute an approved plan (re-checks floors)")
    ay.add_argument("plan_id")
    ay.add_argument("--catalog", default=cat_default, help="ledger catalog")
    ay.add_argument("--json", action="store_true")
    aa = rsub.add_parser("apply-approved", help="apply every approved plan with no result"
                                                " (the storage-relocate wake)")
    aa.add_argument("--catalog", default=cat_default, help="ledger catalog")
    aa.add_argument("--json", action="store_true")
    stp = rsub.add_parser("status", help="every plan and where it stands")
    stp.add_argument("--json", action="store_true")
    rp.set_defaults(fn=_cmd_relocate)


def self_test() -> int:
    """Prove the tool can still fail: refusals refuse, quarantine reverts, diff sees growth."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        (root / "build").mkdir(parents=True)
        (root / "data").mkdir()
        (root / "build" / "x.o").write_bytes(b"0" * 4096)
        (root / "data" / "d.db").write_bytes(b"1" * 4096)
        old = time.time() - 30 * 86400
        os.utime(root / "build" / "x.o", (old, old))
        snap = classify_snapshot(scan(root, max_depth=2, node="selftest"))
        pol = default_policy()
        for r in pol["rules"]:
            r["min_bytes"] = 1
        props = propose(snap, pol)
        b = [p for p in props if p.path.endswith("/build")]
        if not b or not b[0].auto:
            print("self-test FAIL: build-temp not proposed as auto")
            return 1
        refused = False
        try:
            apply(b[0], roots=[Path(td) / "elsewhere"], dry_run=False)
        except ApplyRefused as exc:
            refused = "outside the declared roots" in str(exc)
        if not refused:
            print("self-test FAIL: apply accepted a path outside the roots")
            return 1
        r = apply(b[0], roots=[root], dry_run=False)
        if r["outcome"] != "applied" or (root / "build").exists():
            print("self-test FAIL: quarantine did not move the tree")
            return 1
        q = list_quarantine([root])
        revert(Path(q[0]["entry"]))
        if not (root / "build" / "x.o").exists():
            print("self-test FAIL: revert did not restore the tree")
            return 1
        (root / "data" / "big").write_bytes(b"2" * 65536)
        snap2 = scan(root, max_depth=2, node="selftest")
        d = diff_snapshots(snap, snap2)
        if not any(g["path"].endswith("/data") for g in d["grown"]):
            print("self-test FAIL: diff did not see growth")
            return 1
        data_props = [p for p in propose(classify_snapshot(snap2), pol) if p.path.endswith("/data")]
        if any(p.auto for p in data_props):
            print("self-test FAIL: service-state proposed as auto")
            return 1
        # File index: a duplicate is found, and a rescan re-reads nothing unchanged.
        (root / "data" / "big-copy").write_bytes(b"2" * 65536)
        fdb = _files.open_index(Path(td) / "files.db")
        try:
            _files.scan_files(fdb, [root], node="selftest")
            groups = _files.dupes(fdb, min_bytes=1)["groups"]
            again = _files.scan_files(fdb, [root], node="selftest")
        finally:
            fdb.close()
        if not any(g["count"] == 2 and g["bytes"] == 65536 for g in groups):
            print("self-test FAIL: file index missed a byte-identical pair")
            return 1
        if again["bytes_read"] or again["changed"] or again["new"]:
            print("self-test FAIL: file index re-read unchanged files on rescan")
            return 1
    print("apply/revert guards ok; sweep guards:")
    from ._selftest import run as _sweep_self_test

    if _sweep_self_test() != 0:
        return 1
    print("self-test ok")
    return 0


def _cmd_prospect(a) -> int:
    from .prospect import (
        make_openai_completer,
        prospect_catalogs,
        prospect_path,
        render_triage_markdown,
    )

    complete = None
    model_label = a.llm_model or "local-llm"
    if a.llm_url:
        complete = make_openai_completer(
            a.llm_url,
            model_label,
            api_key=os.environ.get("AWSTORAGE_LLM_API_KEY", ""),
            verify_ssl=not bool(a.insecure_local_tls),
        )

    mounts = [m.strip() for m in (a.active_mount or []) if m and m.strip()]
    if a.target_path:
        min_gb = 0.05 if a.min_gb is None else float(a.min_gb)
        rep = prospect_path(
            a.target_path,
            node=a.node or whoami(),
            depth=a.depth,
            budget_s=a.budget,
            top=a.top,
            min_gb=min_gb,
            complete=complete,
            model_label=model_label,
            catalog_path=a.persist_to,
        )
    else:
        cats = list(a.catalog or [])
        if not cats:
            print("prospect requires a target path or at least one --catalog", file=sys.stderr)
            return 2
        min_gb = 1.0 if a.min_gb is None else float(a.min_gb)
        rep = prospect_catalogs(
            cats,
            node=a.node,
            root=a.root,
            top=a.top,
            min_gb=min_gb,
            max_depth=a.depth,
            inspect_fs=not bool(a.no_inspect_fs),
            active_mounts=mounts,
            complete=complete,
            model_label=model_label,
            persist_to=a.persist_to,
        )

    md = render_triage_markdown(rep)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(
            json.dumps(rep, indent=2) if a.out.endswith(".json") else md,
            encoding="utf-8",
        )
    if a.json:
        print(json.dumps(rep, indent=2))
    else:
        print(md)
    return 0 if rep.get("ok") else 1


def _cmd_ontology_sync(a) -> int:
    from .ontology import extract_storage_dataset, render_ossie_yaml, sync_to_postgres

    if a.export_ossie:
        op = Path(a.export_ossie)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(render_ossie_yaml(), encoding="utf-8")

    cats = list(a.catalog or [])
    if not cats and not a.export_ossie:
        print("ontology-sync requires --catalog and/or --export-ossie", file=sys.stderr)
        return 2

    res: dict = {"ok": True, "ossie_exported": a.export_ossie or None}
    if cats:
        ds = extract_storage_dataset(
            cats,
            files_db_paths=list(a.files_db or []),
            triage_db_path=a.triage_db,
            min_tree_mb=a.min_mb,
            include_local_volumes=not bool(a.no_volumes),
        )
        sync_res = sync_to_postgres(
            ds,
            pg_dsn=a.pg_dsn or os.environ.get("AWSTORAGE_ONTOLOGY_PG_DSN"),
            podman_container=a.podman_container,
            pg_user=a.pg_user,
            pg_db=a.pg_db,
            dry_run=bool(a.dry_run),
        )
        res.update(sync_res)
    if a.json:
        print(json.dumps(res, indent=2))
    else:
        print(json.dumps(res))
    return 0 if res.get("ok") else 1


def _cmd_fleet_sync(a) -> int:
    from .fleet_sync import (
        load_triage_report,
        search_nexus_storage,
        sync_triage_to_nexus,
        sync_triage_to_strata,
    )

    key = os.environ.get("AWSTORAGE_STRATA_KEY") or os.environ.get("AITHER_INTERNAL_SECRET") or ""
    if a.key_file and Path(a.key_file).is_file():
        key = Path(a.key_file).read_text(encoding="utf-8").strip()

    if a.query:
        res = search_nexus_storage(
            a.query,
            nexus_url=a.nexus_url,
            internal_key=key,
            collection=a.collection,
            limit=a.limit,
        )
        print(json.dumps(res, indent=2) if a.json else json.dumps(res))
        return 0 if res.get("ok") else 1

    src = a.triage_source
    if not src:
        print("fleet-sync requires --triage-source (JSON or semantic_triage DB) or --query", file=sys.stderr)
        return 2
    rep = load_triage_report(src)
    out: dict = {"ok": True}
    if not a.skip_strata:
        s_res = sync_triage_to_strata(
            rep,
            strata_url=a.strata_url,
            internal_key=key,
            write_manifest=not bool(a.no_manifest),
            tier=a.tier,
        )
        out["strata"] = s_res
        if not s_res.get("ok"):
            out["ok"] = False
    if not a.skip_nexus:
        n_res = sync_triage_to_nexus(
            rep,
            nexus_url=a.nexus_url,
            internal_key=key,
            collection=a.collection,
        )
        out["nexus"] = n_res
        if not n_res.get("ok"):
            out["ok"] = False
    print(json.dumps(out, indent=2) if a.json else json.dumps(out))
    return 0 if out.get("ok") else 1


def _add_prospect_parsers(sub) -> None:
    pr = sub.add_parser(
        "prospect",
        help="AI + context semantic filesystem triage (finds noise, bloat & stale important files)",
    )
    pr.add_argument("target_path", nargs="?", help="directory or drive to scan+triage directly")
    pr.add_argument("--catalog", action="append", help="existing catalog/inventory SQLite DB (repeatable)")
    pr.add_argument("--node", help="filter or label node id")
    pr.add_argument("--root", help="filter root prefix (e.g. D:/)")
    pr.add_argument("--depth", type=int, default=2)
    pr.add_argument("--budget", type=float, default=120.0)
    pr.add_argument("--top", type=int, default=25)
    pr.add_argument("--min-gb", type=float, default=None, help="minimum folder size in GB (default: 0.05 for direct path, 1.0 for catalog)")
    pr.add_argument("--no-inspect-fs", action="store_true")
    pr.add_argument("--active-mount", action="append", help="live mount path to protect as active_deploy_root")
    pr.add_argument("--llm-url", help="OpenAI-compatible local LLM endpoint (e.g. http://127.0.0.1:11434/v1)")
    pr.add_argument("--llm-model", default="qwen3:8b", help="model name for --llm-url (default: qwen3:8b)")
    pr.add_argument("--insecure-local-tls", action="store_true")
    pr.add_argument("--persist-to", help="SQLite DB path to persist semantic_triage rows")
    pr.add_argument("--out", help="write Markdown (.md) or JSON (.json) report to this file")
    pr.add_argument("--json", action="store_true")
    pr.set_defaults(fn=_cmd_prospect)

    osync = sub.add_parser(
        "ontology-sync",
        help="sync awstorage catalogs + semantic triage into Postgres storage_ontology & export Ossie YAML",
    )
    osync.add_argument("--catalog", action="append", help="catalog/inventory SQLite DB (repeatable)")
    osync.add_argument("--files-db", action="append", help="files.db SQLite path for dupe_groups (repeatable)")
    osync.add_argument("--triage-db", help="optional SQLite DB holding semantic_triage verdicts")
    osync.add_argument("--min-mb", type=float, default=50.0)
    osync.add_argument("--no-volumes", action="store_true")
    osync.add_argument("--pg-dsn", help="Postgres DSN (or $AWSTORAGE_ONTOLOGY_PG_DSN)")
    osync.add_argument("--podman-container", default="auto-ontology-postgres")
    osync.add_argument("--pg-user", default="auto_ontology")
    osync.add_argument("--pg-db", default="auto_ontology")
    osync.add_argument("--export-ossie", help="write Apache Ossie YAML model to this path")
    osync.add_argument("--dry-run", action="store_true")
    osync.add_argument("--json", action="store_true")
    osync.set_defaults(fn=_cmd_ontology_sync)

    fs = sub.add_parser(
        "fleet-sync",
        help="sync Storage Prospector triage into AitherStrata (audit + cold manifest) and AitherNexus (vector RAG)",
    )
    fs.add_argument("--triage-source", help="path to semantic_triage.db or prospect JSON report")
    fs.add_argument("--strata-url", default=os.environ.get("AITHERSTRATA_URL", "https://127.0.0.1:8136"))
    fs.add_argument("--nexus-url", default=os.environ.get("AITHERNEXUS_URL", "http://127.0.0.1:8122"))
    fs.add_argument("--key-file", help="mode-600 file containing AITHER_INTERNAL_SECRET (never passed on argv)")
    fs.add_argument("--tier", default="warm", choices=["hot", "warm", "cold"])
    fs.add_argument("--collection", default="storage_prospector")
    fs.add_argument("--no-manifest", action="store_true")
    fs.add_argument("--skip-strata", action="store_true")
    fs.add_argument("--skip-nexus", action="store_true")
    fs.add_argument("--query", help="semantic search query against AitherNexus storage_prospector collection")
    fs.add_argument("--limit", type=int, default=8)
    fs.add_argument("--json", action="store_true")
    fs.set_defaults(fn=_cmd_fleet_sync)


def main(argv: list[str] | None = None) -> int:
    # GENERATED doctor intercept (gen_aw_doctor.py) -- do not edit
    _dv = locals().get("argv")
    if (_dv if _dv is not None else __import__("sys").argv[1:])[:1] == ["doctor"]:
        from ._doctor import report
        return report()
    # GENERATED repo-state intercept (gen_aw_doctor.py) -- do not edit
    try:
        from awgit import state as _aw_state
    except Exception:
        _aw_state = None
    if _aw_state is not None:
        _sv = locals().get("argv")
        if _aw_state.cli_banner(_sv if _sv is not None else __import__("sys").argv[1:]):
            return 0
    _argv = list(argv) if argv is not None else sys.argv[1:]
    if _argv[:1] == ["manage"] and _argv[1:2] not in (["-h"], ["--help"]):
        return _run_manage(_argv[1:])
    if _argv[:1] == ["inventory"] and _argv[1:2] and _argv[1] in _INVENTORY_VERBS:
        from . import inventory as _inv  # noqa: PLC0415
        return _inv.main(_argv[1:])
    ap = argparse.ArgumentParser(prog="awstorage", description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", action="version", version=f"awstorage {__version__}")
    ap.add_argument("--self-test", action="store_true", help="prove the tool can still fail")
    sub = ap.add_subparsers(dest="cmd")

    s = sub.add_parser("scan", help="scan a root into a snapshot")
    s.add_argument("root")
    s.add_argument("--depth", type=int, default=3)
    s.add_argument("--budget", type=float, default=300.0, help="seconds before TRUNCATED")
    s.add_argument("--top-files", type=int, default=50)
    s.add_argument("--top", type=int, default=30, help="rows to print")
    s.add_argument("--node", help="node name (default: hostname)")
    s.add_argument("--catalog", help="SQLite catalog to store the snapshot in")
    s.add_argument("--json", help="write the snapshot JSON here")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(fn=_cmd_scan)

    i = sub.add_parser("inventory", help="ranked view of a stored snapshot, or all roots")
    i.add_argument("--catalog", required=True)
    i.add_argument("--snapshot", type=int)
    i.add_argument("--node")
    i.add_argument("--root")
    i.add_argument("--top", type=int, default=30)
    i.add_argument("--json", action="store_true")
    i.set_defaults(fn=_cmd_inventory)

    d = sub.add_parser("diff", help="what changed between the two newest snapshots of a root")
    d.add_argument("--catalog", required=True)
    d.add_argument("--root", required=True)
    d.add_argument("--node")
    d.add_argument("--against", type=int, help="older snapshot id (default: previous)")
    d.add_argument("--min-delta", type=int, default=1024 * 1024)
    d.add_argument("--top", type=int, default=15)
    d.add_argument("--json", action="store_true")
    d.set_defaults(fn=_cmd_diff)

    p = sub.add_parser("propose", help="match a snapshot against the policy")
    p.add_argument("--catalog", required=True)
    p.add_argument("--snapshot", type=int, required=True)
    p.add_argument("--policy", help="JSON/YAML policy file (default: shipped policy)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=_cmd_propose)

    ap_ = sub.add_parser("approve", help="a human approves (or rejects) a proposal")
    ap_.add_argument("--catalog", required=True)
    ap_.add_argument("--proposal", type=int, required=True)
    ap_.add_argument("--reject", action="store_true")
    ap_.add_argument("--note")
    ap_.set_defaults(fn=_cmd_approve)

    a_ = sub.add_parser("apply", help="carry out a proposal (dry-run unless --yes)")
    a_.add_argument("--catalog", required=True)
    a_.add_argument("--proposal", type=int, required=True)
    a_.add_argument("--root", required=True, help="declared root the path must be under")
    a_.add_argument("--yes", action="store_true")
    a_.set_defaults(fn=_cmd_apply)

    q = sub.add_parser("quarantine", help="list or purge quarantined trees under a root")
    q.add_argument("--root", required=True)
    q.add_argument("--purge-older-than", type=float, metavar="DAYS")
    q.add_argument("--yes", action="store_true")
    q.set_defaults(fn=_cmd_quarantine)

    r = sub.add_parser("revert", help="restore a quarantined tree to its origin")
    r.add_argument("entry")
    r.set_defaults(fn=_cmd_revert)

    g = sub.add_parser("graph", help="snapshot as nodes/edges JSON")
    g.add_argument("--catalog", required=True)
    g.add_argument("--snapshot", type=int, required=True)
    g.add_argument("--min-bytes", type=int, default=0)
    g.set_defaults(fn=_cmd_graph)

    psh = sub.add_parser("push", help="push a stored snapshot to Genesis through the MCP gateway")
    psh.add_argument("--catalog", required=True)
    psh.add_argument("--snapshot", type=int, help="default: newest matching --node/--root")
    psh.add_argument("--node", help="node id to push as (default: the snapshot's own node)")
    psh.add_argument("--root")
    psh.add_argument("--gateway", help=f"default: {os.environ.get('AWSTORAGE_GATEWAY', '')}"
                                       " or http://127.0.0.1:8182/mcp")
    psh.add_argument("--bearer-file", help="default: ~/.aither/session-bearer")
    psh.set_defaults(fn=_cmd_push)

    nr = sub.add_parser("node-run", help="fetch orders, apply them, scan, push -- the loop"
                                          " every node runs")
    nr.add_argument("--node", required=True, help="node id to run as")
    nr.add_argument("--root", action="append", required=True, dest="root",
                    help="a declared root to scan; repeat for more than one")
    nr.add_argument("--gateway")
    nr.add_argument("--bearer-file")
    nr.add_argument("--depth", type=int, default=3)
    nr.add_argument("--budget", type=float, default=300.0)
    nr.add_argument("--collector", help="comma-separated: podman,journal")
    nr.add_argument("--interval", type=float, default=900.0, help="seconds between passes"
                                                                    " when not --once")
    nr.add_argument("--once", action="store_true", help="run one pass and exit"
                                                          " (default: loop forever)")
    nr.add_argument("--orders-only", action="store_true",
                    help="fetch, apply and report approved orders; no scan, no push (the"
                         " caller already scanned the roots)")
    nr.set_defaults(fn=_cmd_node_run)

    h = sub.add_parser("hash", help="sha256 a file or a directory tree, on demand")
    h.add_argument("path", nargs="+")
    h.set_defaults(fn=_cmd_hash)

    _add_files_parser(sub)

    w = sub.add_parser("whoami", help="the node id every verb speaks for")
    w.add_argument("--json", action="store_true")
    w.set_defaults(fn=_cmd_whoami)

    mg = sub.add_parser("manage", help="revert a carded manage proposal, list shares"
                                       " (python -m awstorage.manage)")
    mg.add_argument("rest", nargs=argparse.REMAINDER)
    mg.set_defaults(fn=_cmd_manage)

    sw = sub.add_parser("sweep", help="retention sweep: measure, guard, harvest, remove"
                                       " (dry-run unless --yes)")
    sw.add_argument("--rules", help="comma-separated rule names (presets: agent-scratch,"
                                    " temp-toplevel); default: the --policy file's rules")
    sw.add_argument("--policy", help="JSON policy file with a `retention` list")
    grp = sw.add_mutually_exclusive_group()
    grp.add_argument("--dry-run", action="store_true", help="print the plan (the default)")
    grp.add_argument("--yes", action="store_true", help="act")
    sw.add_argument("--harvest-to", default=str(_AITHER / "harvest"),
                    help="harvest shelf dir (default ~/.aither/harvest), or strata:<hot|warm|"
                         "cold> to ship verified harvests to AitherStrata (key from"
                         " $AWSTORAGE_STRATA_KEY, URL from $AITHERSTRATA_URL)")
    sw.add_argument("--harvest-offdrive", action="store_true",
                    help="refuse a shelf on the same drive as the item")
    sw.add_argument("--emergency-free-gb", type=float,
                    help="below this free space on an item's drive, max_idle is halved and"
                         " rules with emergency_delete DELETE (after a verified harvest)"
                         " instead of quarantining")
    sw.add_argument("--measure-cap-s", type=float, default=120.0, metavar="SECONDS",
                    help="per-item age-walk cap (default 120); past it the item is judged"
                         " by its top mtime + a 2000-file sample; negative = no cap")
    sw.add_argument("--receipt", help="write the receipt JSON here (on every exit path)")
    sw.add_argument("--time-budget", type=float, default=3000.0, metavar="SECONDS",
                    help="stop cleanly after this long, receipt marked truncated (default"
                         " 3000: inside a 3600 s scheduler timeout); 0 = no limit")
    sw.add_argument("--json", action="store_true", help="print the receipt as JSON")
    sw.add_argument("--catalog", default=str(_AITHER / "awstorage" / "catalog.db"),
                    help="catalog whose ledger records every decision")
    sw.add_argument("--no-catalog", action="store_true")
    sw.add_argument("--live-ids", help=f"file of live ids, one per line (also ${LIVE_IDS_ENV})")
    sw.add_argument("--audit-log", help="awdit log (default ~/.aither/awstorage/audit.log)")
    sw.add_argument("--no-audit", action="store_true")
    sw.add_argument("--require-audit", action="store_true",
                    help="refuse to remove anything unless awdit records it (exit 2)")
    sw.add_argument("--seal-key", help="awseal key for sealing each harvested item dir"
                                       " (default: awseal's own key location, if any)")
    sw.add_argument("--no-seal", action="store_true", help="do not seal harvested item dirs")
    sw.add_argument("--publish-to", help="awshare-publish each touched harvest day here")
    sw.add_argument("--land-to-awm", metavar="SCOPE",
                    help="land one awm memory per harvested item at SCOPE")
    sw.add_argument("--awm-db", help="awm db (default: awm's own)")
    sw.add_argument("--snapshot-store", help="awrecover store for rules with snapshot: true")
    sw.add_argument("--floors", help="C:=40,E:=30 (GB): an item is KEPT rather than harvested"
                                     " onto a shelf drive under its floor (default"
                                     " $AWSTORAGE_FLOORS)")
    sw.set_defaults(fn=_cmd_sweep)

    au = sub.add_parser("audit", help="verify the sweep audit log (awdit)")
    au.add_argument("audit_cmd", choices=["verify"])
    au.add_argument("--audit-log")
    au.add_argument("--json", action="store_true")
    au.set_defaults(fn=_cmd_audit)

    hv = sub.add_parser("harvest", help="verify seals on / publish a harvest shelf")
    hsub = hv.add_subparsers(dest="harvest_cmd", required=True)
    hvv = hsub.add_parser("verify", help="check every item seal under a shelf")
    hvv.add_argument("shelf")
    hvv.add_argument("--expect-key", help="publisher public key (hex) to trust")
    hvv.add_argument("--json", action="store_true")
    hvp = hsub.add_parser("publish", help="awshare-bundle one day's harvest")
    hvp.add_argument("day_dir")
    hvp.add_argument("--to", required=True)
    hvp.add_argument("--seal-key")
    hvp.add_argument("--json", action="store_true")
    hv.set_defaults(fn=_cmd_harvest)

    _add_relocate_parser(sub)
    _add_prospect_parsers(sub)
    from .cli_suggest import add_parsers
    add_parsers(sub)
    from .offload import add_parsers as add_offload_parsers
    add_offload_parsers(sub)

    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if not a.cmd:
        ap.print_help()
        return 2
    return a.fn(a)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
