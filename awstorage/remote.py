"""remote.py -- the gateway client a node runner uses to push what it found.

Genesis publishes NO host port (the LBs are retired, and Strata's own port is
not mirrored to the host either) -- so the one sanctioned path from a node's
disk to the fleet catalog is through the MCP gateway's `tools/call`, the same
wire protocol every other host-side client on this platform speaks (verified
against the live gateway 2026-08-25; see `awdelphi.gateway` for the sibling
implementation this one mirrors, stdlib-only where that one uses httpx):

    POST {base_url}  initialize             -> Mcp-Session-Id header
    POST {base_url}  notifications/initialized
    POST {base_url}  tools/call             -> JSON or text/event-stream

Two tools carry a node runner's whole job: `storage_ingest_scan` (a snapshot,
one chunk at a time) and `storage_report_apply` (ledger rows for what the
node just did). `storage_requests` reads back what a human approved for this
node. There is deliberately no tool this client can use to APPROVE anything
of its own -- see `policy.py`'s authorization pipeline; a node runner only
ever acts on an order it received, never one it invented.

**Never `verify=False`.** An https gateway is verified against a CA candidate
if this host has one installed (the fleet's internal root), or the platform
default trust store otherwise -- never with certificate checking disabled.
Auth is a bearer token read fresh from `~/.aither/session-bearer` (or
`--bearer-file`) on every connect, matching the fleet-wide credential
doctrine: a session picks up a rotated bearer without a restart.

**A push that writes nothing is a failure, not an empty success.** Genesis
caps a part at 8 MB and 50,000 trees and 413s past either; `push_snapshot`
chunks by SIZE (never assumes a tree count is safe) and refuses to report
success when the fleet wrote zero entries for what was pushed -- a silent
zero here is indistinguishable from "nothing changed on disk", and it is
usually "the push failed".
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterable

from . import __version__

DEFAULT_GATEWAY_URL = os.environ.get("AWSTORAGE_GATEWAY", "http://127.0.0.1:8182/mcp")
DEFAULT_GATEWAY_TIMEOUT_S = float(os.environ.get("AWSTORAGE_GATEWAY_TIMEOUT_S", "180"))
DEFAULT_BEARER_FILE = Path.home() / ".aither" / "session-bearer"
PROTOCOL_VERSION = "2025-06-18"

# Genesis's own cap (routers/storage.py MAX_PART_BYTES); a safety margin is
# subtracted before chunking so our size ESTIMATE (per-tree json.dumps, no
# separators) never lands right on the server's real Content-Length check.
MAX_PART_BYTES = 8 * 1024 * 1024
_CHUNK_SAFETY_MARGIN = 512 * 1024

_CA_CANDIDATES = (
    Path(r"C:/AitherOS-Data/Library/Data/tls/ca-chain.pem"),
    Path("/app/AitherOS/Library/Data/tls/ca-chain.pem"),
    Path("/etc/aither/tls/ca-chain.pem"),
)


class GatewayError(RuntimeError):
    """The gateway refused, was unreachable, or returned something unusable."""


def resolve_ca() -> str | None:
    for cand in _CA_CANDIDATES:
        if cand.is_file():
            return str(cand)
    return None


def _ssl_context(url: str) -> ssl.SSLContext | None:
    """None for a plain-http base url (the local gateway); for https, a
    verifying context -- against a fleet CA if one is installed on this
    host, the platform trust store otherwise. Certificate checking is never
    disabled."""
    if not url.lower().startswith("https://"):
        return None
    ca = resolve_ca()
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


class GatewayClient:
    """A tiny MCP client: handshake once, call tools, re-handshake on a lost
    session. Mirrors `awdelphi.gateway.GatewayClient`'s verified wire
    behaviour with stdlib `urllib` instead of `httpx` -- this package speaks
    to nothing else, by design (see the package docstring)."""

    def __init__(self, base_url: str | None = None, bearer_file: Path | str | None = None,
                 timeout_s: float | None = None) -> None:
        self.base_url = (base_url or DEFAULT_GATEWAY_URL).rstrip("/")
        self.bearer_file = Path(bearer_file) if bearer_file else DEFAULT_BEARER_FILE
        self.timeout_s = DEFAULT_GATEWAY_TIMEOUT_S if timeout_s is None else timeout_s
        self._session_id: str | None = None
        self._ctx = _ssl_context(self.base_url)

    # ------------------------------------------------------------------ auth

    def _bearer(self) -> str:
        try:
            token = self.bearer_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise GatewayError(
                f"cannot read bearer at {self.bearer_file} -- run "
                "`python AitherOS/dev/tools/mint_session_bearer.py` to mint one"
            ) from exc
        if not token:
            raise GatewayError(f"bearer file {self.bearer_file} is empty -- run "
                                "`python AitherOS/dev/tools/mint_session_bearer.py`")
        return token

    def _headers(self, with_session: bool = True) -> dict:
        headers = {
            "MCP-Protocol-Version": PROTOCOL_VERSION,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {self._bearer()}",
        }
        if with_session and self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    # ------------------------------------------------------------- transport

    def _raw_post(self, body: dict, headers: dict) -> tuple[int, Any, bytes]:
        """POST one JSON-RPC message. Returns (status, headers-object, body-bytes).
        `headers` supports case-insensitive `.get()` (an HTTPMessage), whether
        the call succeeded or the server answered with an error status."""
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base_url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s,  # noqa: S310
                                         context=self._ctx) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read()
        except urllib.error.URLError as exc:
            raise GatewayError(f"gateway unreachable at {self.base_url}: {exc.reason}") from exc
        except (TimeoutError, OSError) as exc:
            raise GatewayError(f"gateway unreachable at {self.base_url}: {exc}") from exc

    # ---------------------------------------------------------------- wire

    def connect(self) -> "GatewayClient":
        """initialize + notifications/initialized; returns self."""
        body = {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                "clientInfo": {"name": "awstorage", "version": __version__},
            },
        }
        status, headers, _raw = self._raw_post(body, self._headers(with_session=False))
        if status in (401, 403):
            raise GatewayError(
                f"gateway refused ({status}) -- re-mint the session bearer: "
                "`python AitherOS/dev/tools/mint_session_bearer.py`")
        if status >= 400:
            raise GatewayError(f"gateway handshake failed: HTTP {status}")
        session = headers.get("Mcp-Session-Id") if headers is not None else None
        if not session:
            raise GatewayError("gateway did not return Mcp-Session-Id on initialize")
        self._session_id = session
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                    expect_result=False)
        return self

    def _post(self, body: dict, expect_result: bool = True) -> Any:
        status, headers, raw = self._raw_post(body, self._headers())
        if status in (401, 403):
            raise GatewayError(
                f"gateway refused ({status}) -- re-mint the session bearer: "
                "`python AitherOS/dev/tools/mint_session_bearer.py`")
        if status == 404:
            raise GatewayError("session lost -- re-handshake required")
        if status >= 400:
            raise GatewayError(f"gateway call failed: HTTP {status}")
        # A notification (and HTTP 202) carries NO response body -- that is the
        # streamable-HTTP spec, not a broken gateway (see awdelphi.gateway).
        if status == 202 or not expect_result:
            return None
        if not raw.strip():
            raise GatewayError(f"gateway returned an EMPTY body for HTTP {status}")
        content_type = headers.get("Content-Type", "") if headers is not None else ""
        payload = _parse_response(raw, content_type)
        if payload.get("error"):
            raise GatewayError(f"gateway error: {payload['error']}")
        return payload.get("result")

    def call_tool(self, name: str, args: dict) -> Any:
        """Call one MCP tool; returns the parsed result. Re-handshakes once on
        a lost session (404), then re-issues the call."""
        body = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": name, "arguments": args}}
        try:
            result = self._post(body)
        except GatewayError as exc:
            if "session lost" not in str(exc):
                raise
            self._session_id = None
            self.connect()
            result = self._post(body)
        return _extract_text_result(result)


def _parse_response(raw: bytes, content_type: str) -> dict:
    """Parse a JSON-RPC response that may be plain JSON or text/event-stream."""
    text = raw.decode("utf-8", errors="replace")
    if "text/event-stream" in (content_type or ""):
        for line in text.splitlines():
            if line.startswith("data:"):
                candidate = line[5:].strip()
                try:
                    payload = json.loads(candidate)
                except json.JSONDecodeError:
                    continue
                if isinstance(payload, dict) and ("result" in payload or "error" in payload):
                    return payload
        raise GatewayError("gateway SSE response carried no JSON-RPC result")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise GatewayError(f"gateway returned non-JSON: {text[:200]!r}") from exc
    if not isinstance(payload, dict):
        raise GatewayError(f"gateway returned an unusable payload: {payload!r}")
    return payload


def _extract_text_result(result: Any) -> Any:
    """MCP tools/call returns {content: [{type: text, text: ...}], isError}."""
    if not isinstance(result, dict):
        return result
    if result.get("isError"):
        raise GatewayError(f"tool error: {result.get('content', [])!r}")
    texts: list[str] = []
    for item in result.get("content", []) or []:
        if isinstance(item, dict) and item.get("type") == "text":
            texts.append(item.get("text", ""))
    if not texts:
        return result.get("result", result)
    joined = "\n".join(texts).strip()
    try:
        return json.loads(joined)
    except (json.JSONDecodeError, TypeError):
        return joined


# ---------------------------------------------------------------------------
# awstorage-shaped operations over the wire
# ---------------------------------------------------------------------------


def _chunk_trees(trees: list[dict], max_bytes: int) -> list[list[dict]]:
    """Split `trees` into groups whose SERIALIZED size stays under `max_bytes`.
    A single tree larger than the cap still gets its own chunk (never dropped,
    never split mid-object) -- the caller/server decides what to do with an
    oversize part."""
    chunks: list[list[dict]] = []
    current: list[dict] = []
    current_bytes = 2  # "[" + "]"
    for t in trees:
        t_bytes = len(json.dumps(t, separators=(",", ":")).encode("utf-8")) + 1
        if current and current_bytes + t_bytes > max_bytes:
            chunks.append(current)
            current = []
            current_bytes = 2
        current.append(t)
        current_bytes += t_bytes
    if current or not chunks:
        chunks.append(current)
    return chunks


def _part_snapshot(base: dict, trees: list[dict], *, include_top_files: bool) -> dict:
    part = {k: v for k, v in base.items() if k not in ("trees", "top_files")}
    part["trees"] = trees
    part["top_files"] = list(base.get("top_files", [])) if include_top_files else []
    return part


def push_snapshot(client: GatewayClient, node_id: str, snapshot: dict,
                   *, max_bytes: int = MAX_PART_BYTES) -> dict:
    """Push one snapshot to Genesis through `storage_ingest_scan`, chunked so
    no part exceeds `max_bytes` serialized. Raises GatewayError -- refusing to
    report success -- when the fleet wrote zero entries for what was sent, or
    when any part is refused outright (a non-2xx from the tool)."""
    trees = list(snapshot.get("trees", []))
    if not trees:
        raise GatewayError(
            f"push refused: snapshot for {node_id}:{snapshot.get('root')} has no trees")
    safe_max = max(64 * 1024, int(max_bytes) - _CHUNK_SAFETY_MARGIN)
    chunks = _chunk_trees(trees, safe_max)
    parts = len(chunks)
    entries_written = 0
    results = []
    for i, chunk in enumerate(chunks, start=1):
        part_snap = _part_snapshot(snapshot, chunk, include_top_files=(i == 1))
        snapshot_json = json.dumps(part_snap, separators=(",", ":"))
        result = client.call_tool("storage_ingest_scan", {
            "node_id": node_id, "snapshot_json": snapshot_json,
            "part": i, "parts": parts,
        })
        if isinstance(result, dict) and result.get("error"):
            raise GatewayError(
                f"push part {i}/{parts} for {node_id}:{snapshot.get('root')} "
                f"refused: {result['error']}")
        written = 0
        if isinstance(result, dict):
            written = int(result.get("entries_written", result.get("trees", 0)) or 0)
        entries_written += written
        results.append(result)
    if entries_written == 0:
        raise GatewayError(
            f"push for {node_id}:{snapshot.get('root')} wrote 0 entries across "
            f"{parts} part(s) -- treated as a FAILED push, not an empty one")
    return {"node_id": node_id, "root": snapshot.get("root"), "parts": parts,
            "entries_written": entries_written, "results": results}


def push_snapshots(client: GatewayClient, node_id: str, snapshots: Iterable[dict],
                    *, max_bytes: int = MAX_PART_BYTES) -> list[dict]:
    """`push_snapshot` over several snapshots (one per declared root, one per
    collector) -- a node has more than one disk and more than one engine.
    Raises on the FIRST one that fails; callers that want a partial success
    (push what you can, report the rest as errors) call `push_snapshot`
    themselves per snapshot instead."""
    return [push_snapshot(client, node_id, snap, max_bytes=max_bytes) for snap in snapshots]


def fetch_requests(client: GatewayClient, node_id: str) -> dict:
    """Orders for this node runner: proposals a HUMAN has approved. Never a
    proposal this client raised or approved itself.

    Two error shapes reach here, and both must raise. `mcp_awstorage._get()`
    (the shipped tool this call wraps) wraps a NETWORK exception as
    `{"error": ...}` -- but an HTTP error status with a valid JSON body (a
    401 from `get_auth_caller`, a 403 for an unknown node) reaches
    `resp.json()` untouched, and FastAPI's own default body for that is
    `{"detail": "..."}`. Treating either shape as "zero orders" would
    silently stop applying every human-approved order on this node -- with
    `entries_written` from the unrelated scan+push half still nonzero, so
    `run_once` never raises and nothing is recorded in `summary["errors"]`.
    """
    result = client.call_tool("storage_requests", {"node_id": node_id})
    if isinstance(result, dict) and result.get("error"):
        raise GatewayError(f"fetch_requests for {node_id} refused: {result['error']}")
    if isinstance(result, dict) and "orders" not in result and result.get("detail"):
        raise GatewayError(f"fetch_requests for {node_id} refused: {result['detail']}")
    if not isinstance(result, dict):
        return {"node_id": node_id, "orders": [], "count": 0}
    return result


def report_apply(client: GatewayClient, node_id: str, rows: list[dict]) -> dict:
    """Report apply outcomes (dry-run, applied, refused, drifted -- whatever
    `policy.apply()` returned) for orders this node acted on.

    Same guard as `fetch_requests`, for the same reason: a FastAPI
    `{"detail": ...}` body from a rejected `/ledger/{node_id}` POST is not
    `{"error": ...}` and would otherwise land in `summary["reported"]` as if
    the ledger write had succeeded.
    """
    if not rows:
        return {"written": 0, "skipped": "no rows to report"}
    result = client.call_tool("storage_report_apply", {
        "node_id": node_id, "rows_json": json.dumps(rows, separators=(",", ":")),
    })
    if isinstance(result, dict) and result.get("error"):
        raise GatewayError(f"report_apply for {node_id} refused: {result['error']}")
    if isinstance(result, dict) and "written" not in result and result.get("detail"):
        raise GatewayError(f"report_apply for {node_id} refused: {result['detail']}")
    return result if isinstance(result, dict) else {"raw": result}


# ---------------------------------------------------------------------------
# file index push (`awstorage files push`) -- the delta protocol
# ---------------------------------------------------------------------------
#
# One body per part: {scan_id, root, since_seq, to_seq, part, parts, upserts,
# deletes, truncated, volumes, scanned_at}. since_seq is what the fleet last
# acknowledged for this root (0 == full resync). Genesis answers a seq gap with
# HTTP 409 {resync}; the pusher then resends the root in full, once. A part whose
# deletes pass 50k is accepted as a JOB (HTTP 202 + job id) and is never retried
# -- the 30 s MCP timeout is not a failure signal for it.

#: Genesis's per-part row cap for POST /files/{node} (awstorage.files.MAX_PART_ROWS).
MAX_FILE_ROWS = 50_000


class ResyncNeeded(GatewayError):
    """Genesis holds a different seq for this root; resend it in full."""


def _is_resync(result: Any) -> bool:
    if not isinstance(result, dict):
        return False
    if result.get("resync"):
        return True
    d = result.get("detail")
    return isinstance(d, dict) and bool(d.get("resync"))


def _scan_id(node_id: str) -> str:
    import re  # noqa: PLC0415
    import secrets  # noqa: PLC0415
    import time  # noqa: PLC0415

    safe = re.sub(r"[^A-Za-z0-9_.-]", "-", node_id)[:32] or "node"
    return f"{safe}.{int(time.time())}.{secrets.token_hex(4)}"


def _push_root(client: GatewayClient, db: Any, node_id: str, root: dict,
               volumes: list | None, max_bytes: int, max_rows: int) -> dict:
    from . import files as awfiles  # noqa: PLC0415

    since = int(root["pushed_seq"] or 0)
    for _attempt in (1, 2):
        scan_id = _scan_id(node_id)
        sent = written = unchanged = rejected = pruned = parts = 0
        to_seq, job = None, None
        try:
            for body in awfiles.push_parts(
                    db, node=node_id, root=root["root"], since_seq=since, scan_id=scan_id,
                    truncated=bool(root["truncated"]), volumes=volumes,
                    scanned_at=root.get("scanned_at"), max_bytes=max_bytes,
                    max_rows=max_rows):
                to_seq = body["to_seq"]
                result = client.call_tool("storage_ingest_files", {
                    "node_id": node_id, "body_json": json.dumps(body, separators=(",", ":")),
                    "part": body["part"], "parts": body["parts"]})
                if _is_resync(result):
                    raise ResyncNeeded(f"{root['root']}: fleet index is not at seq {since}")
                if isinstance(result, dict) and result.get("job_id"):
                    job = result["job_id"]  # a large prune runs server-side; never re-sent
                elif isinstance(result, dict) and (result.get("error") or (
                        "written" not in result and result.get("detail"))):
                    raise GatewayError(
                        f"files push part {body['part']}/{body['parts']} for {node_id}:"
                        f"{root['root']} refused: {result.get('error') or result.get('detail')}")
                elif isinstance(result, dict):
                    written += int(result.get("written") or 0)
                    unchanged += int(result.get("unchanged") or 0)
                    rejected += int(result.get("rejected") or 0)
                    pruned += int(result.get("pruned") or 0)
                sent += len(body["upserts"]) + len(body["deletes"])
                parts += 1
        except ResyncNeeded:
            if since == 0:
                raise GatewayError(f"{node_id}:{root['root']}: Genesis refused a FULL resync")
            awfiles.reset_pushed(db, node=node_id, root=root["root"])
            since = 0
            continue
        upserts_sent = sent
        if upserts_sent and job is None and written + unchanged == 0 and pruned == 0:
            raise GatewayError(
                f"files push for {node_id}:{root['root']} wrote 0 of {sent} rows across "
                f"{parts} part(s) -- treated as a FAILED push")
        if to_seq is not None:
            awfiles.mark_pushed(db, node=node_id, root=root["root"], to_seq=to_seq)
        return {"root": root["root"], "since_seq": since, "to_seq": to_seq, "parts": parts,
                "sent": sent, "written": written, "unchanged": unchanged,
                "rejected": rejected, "pruned": pruned, "job_id": job,
                "resync": since == 0}
    raise GatewayError(f"{node_id}:{root['root']}: resync loop")  # pragma: no cover


# ---------------------------------------------------------------------------
# node-token transport -- a REMOTE device pushes its own index
# ---------------------------------------------------------------------------
#
# The MCP gateway above listens on the platform host's loopback only, so a laptop, the
# OptiPlex or the DGX could never push its own index (2026-11-07: the DGX's files.db had
# to be copied to the host and pushed from there). A device pushes the way it already
# reports everything else: to the public API, with the capability token it was handed
# when it enrolled (``adk pair``/``adk enroll`` -> ~/.aither/node_auth.json
# ``bearer_token``; ``bootstrap/join.sh`` -> ``node-token``). Genesis binds the write to
# the TOKEN's tenant and node (routers/storage.py ``_ingest_scope``): this client never
# sends a tenant, and it refuses to push for any node but the one its credential names.

DEFAULT_API_URL = os.environ.get("AWSTORAGE_API", "https://api.aitherium.com")
NODE_FILES_PATH = "/v1/storage/files/"


def load_node_credential(node_id_file: Path | None = None) -> dict:
    """{"node_id", "token", "source"} of this device's enrollment; GatewayError if it has
    none (a device that never enrolled has nothing to push AS)."""
    from .identity import credential_files, read_registration  # noqa: PLC0415

    for f in credential_files(node_id_file):
        reg = read_registration(f)
        if reg.get("node_id") and reg.get("token"):
            return {"node_id": reg["node_id"], "token": reg["token"], "source": str(f)}
    raise GatewayError("this device holds no enrollment credential (node_auth.json /"
                       " node-token) -- enrol it first: adk pair <code>, or adk enroll")


class NodeTokenClient:
    """The `call_tool` surface `push_files` uses, over HTTPS to the public API with the
    device's own token. Only `storage_ingest_files` is carried -- a node pushes its index
    and does nothing else through here."""

    def __init__(self, node_id: str, token: str, base_url: str | None = None,
                 timeout_s: float = 120.0, opener: Any = None) -> None:
        if not node_id or not token:
            raise GatewayError("node-token push needs the node id AND its token")
        self.node_id = node_id
        self._token = token
        self.base_url = (base_url or DEFAULT_API_URL).rstrip("/")
        if not self.base_url.lower().startswith("https://"):
            raise GatewayError(f"refusing to send a node credential over {self.base_url!r}"
                               " -- the API must be https")
        self.timeout_s = timeout_s
        self._ctx = _ssl_context(self.base_url)
        self._open = opener or urllib.request.urlopen

    def connect(self) -> "NodeTokenClient":
        return self

    def call_tool(self, name: str, arguments: dict) -> Any:
        import urllib.parse  # noqa: PLC0415

        if name != "storage_ingest_files":
            raise GatewayError(f"{name}: the node-token transport carries only index pushes")
        node = str(arguments.get("node_id") or "")
        if node != self.node_id:
            raise GatewayError(f"this credential is for node {self.node_id!r}; refusing to"
                               f" push as {node!r}")
        url = self.base_url + NODE_FILES_PATH + urllib.parse.quote(node, safe="")
        req = urllib.request.Request(
            url, data=str(arguments.get("body_json") or "{}").encode("utf-8"), method="POST",
            headers={"Authorization": f"Bearer {self._token}",
                     "Content-Type": "application/json",
                     "User-Agent": f"awstorage/{__version__}"})
        try:
            with self._open(req, timeout=self.timeout_s, context=self._ctx) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace") if exc.fp else ""
            try:
                parsed = json.loads(detail)
            except ValueError:
                parsed = None
            if exc.code == 409 and isinstance(parsed, dict):
                return parsed  # {"detail": {"resync": true, ...}} -> _is_resync
            why = parsed.get("detail") if isinstance(parsed, dict) else detail
            raise GatewayError(f"POST {url} -> HTTP {exc.code}: {str(why)[:300]}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise GatewayError(f"cannot reach {self.base_url}: {exc}") from exc
        try:
            out = json.loads(raw or b"{}")
        except ValueError as exc:
            raise GatewayError(f"POST {url}: response is not JSON") from exc
        if not isinstance(out, dict):
            raise GatewayError(f"POST {url}: unexpected {type(out).__name__}")
        return out


def push_files(client: Any, db: Any, node_id: str, *,
               volumes: list | None = None, roots: list[str] | None = None,
               max_bytes: int = MAX_PART_BYTES - _CHUNK_SAFETY_MARGIN,
               max_rows: int = MAX_FILE_ROWS) -> dict:
    """Push every indexed root of `node_id` from a files.db connection: a delta since
    what the fleet last acknowledged, or a full resync when it has nothing or answers
    409. Raises GatewayError on a refused part or a push that wrote nothing."""
    from . import files as awfiles  # noqa: PLC0415

    todo = [r for r in awfiles.local_roots(db, node_id) if not roots or r["root"] in roots]
    if not todo:
        raise GatewayError(f"nothing indexed for node {node_id} -- run `awstorage files scan`")
    out = [_push_root(client, db, node_id, r, volumes, max_bytes, max_rows) for r in todo]
    return {"node_id": node_id, "roots": out,
            "sent": sum(r["sent"] for r in out), "written": sum(r["written"] for r in out),
            "parts": sum(r["parts"] for r in out)}


def fetch_manage_order(client: GatewayClient, node_id: str, proposal_id: int) -> dict:
    """One card order with its approving decision record, read by Genesis from the
    decision plane: ``{"order": {...}, "card": {...}}``. The node re-verifies the
    card itself (`awstorage.manage.verify_card`); Genesis is not trusted alone.

    Rides the gateway tool `storage_manage_order` (Genesis GET
    /api/v1/storage/manage/orders/{node}/{proposal_id})."""
    result = client.call_tool("storage_manage_order",
                              {"node_id": node_id, "proposal_id": int(proposal_id)})
    if isinstance(result, dict) and (result.get("error") or
                                     ("order" not in result and result.get("detail"))):
        raise GatewayError(f"manage order {proposal_id} for {node_id} refused: "
                           f"{result.get('error') or result.get('detail')}")
    if not isinstance(result, dict):
        raise GatewayError(f"manage order {proposal_id}: unexpected {type(result).__name__}")
    return result


def report_manage(client: GatewayClient, node_id: str, rows: list[dict]) -> dict:
    """Move card orders out of `approved` in Genesis (applied/drifted/refused/failed)
    so a refused order leaves the queue. Evidence, not authority: Genesis only moves
    an `approved`/`executing` proposal of THIS node forward, never approves one.

    Rides the gateway tool `storage_manage_report` (Genesis POST
    /api/v1/storage/manage/report/{node})."""
    result = client.call_tool("storage_manage_report", {
        "node_id": node_id, "rows_json": json.dumps(rows, separators=(",", ":"), default=str),
    })
    if isinstance(result, dict) and (result.get("error") or
                                     ("updated" not in result and result.get("detail"))):
        raise GatewayError(f"report_manage for {node_id} refused: "
                           f"{result.get('error') or result.get('detail')}")
    return result if isinstance(result, dict) else {"raw": result}
