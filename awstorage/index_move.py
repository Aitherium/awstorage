"""Move the file index (files.db) to another directory and leave a pointer behind.

``python -m awstorage.index_move --to D:/aither-index/awstorage`` -- the lane for the host step
of #20034 (2026-12-03): a 13.9 GB files.db in ~/.aither/awstorage held C: under its 40 GiB
floor for two months. Every stage refuses on doubt, and the old copy is deleted only after
the new one verifies:

  checkpoint  ``PRAGMA wal_checkpoint(TRUNCATE)`` so files.db alone holds every row; a busy
              checkpoint (a writer is active) refuses
  copy        to ``<dest>/files.db.partial``, then an atomic rename. An existing
              ``<dest>/files.db`` is kept as ``files.db.prev-<UTC stamp>``, never overwritten
  verify      same size, the same ``files`` row count and the same ``meta`` seq on both sides
  cutover     write ``files.db.location`` beside the catalog (what ``default_index_path``
              follows), then remove the old files.db and its -wal / -shm

Reversible: run it again with ``--to`` the old directory. The pointer is written BEFORE the
old copy goes, so no reader can resolve to a missing index between the two steps.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from . import files as _files

GIB = 1024 ** 3


class IndexMoveError(RuntimeError):
    """A stage refused; the message names it. Nothing was deleted."""


def _facts(path: Path) -> tuple:
    db = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=30)
    try:
        rows = db.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        seq = db.execute("SELECT v FROM meta WHERE k = 'seq'").fetchone()
        return rows, (seq[0] if seq else None)
    finally:
        db.close()


def _free_bytes(path: Path) -> int:
    probe = path
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    return shutil.disk_usage(str(probe)).free


def move_index(dest_dir: str | os.PathLike, *, catalog: str | os.PathLike | None = None,
               min_free_after_gb: float = 0.0, apply: bool = True,
               free_bytes: Optional[Callable[[Path], int]] = None) -> Dict[str, Any]:
    """Move the index ``default_index_path(catalog)`` resolves to into `dest_dir`.

    Args:
        dest_dir: the directory that will hold files.db (created if missing).
        catalog: the catalog whose index moves (default: the default catalog).
        min_free_after_gb: refuse when the destination drive would be left with less.
        apply: False = plan only, nothing is touched.
        free_bytes: injectable free-space probe (tests).

    Returns:
        A receipt: ``status`` (``moved`` | ``planned`` | ``already-there``), ``src``,
        ``dest``, ``bytes``, ``rows``, ``seq``, ``pointer``, ``kept_previous``.

    Raises:
        IndexMoveError: a stage refused (busy writer, no room, verification mismatch).
    """
    free_bytes = free_bytes or _free_bytes
    cat = Path(catalog) if catalog else _files.default_catalog_path()
    src = _files.default_index_path(cat)
    dest_dir = Path(os.path.expanduser(str(dest_dir)))
    dest = dest_dir / "files.db"
    pointer = cat.with_name(_files.INDEX_POINTER)
    out: Dict[str, Any] = {"src": str(src), "dest": str(dest), "pointer": str(pointer),
                           "kept_previous": None}
    if os.path.normcase(str(src.resolve())) == os.path.normcase(str(dest.resolve())):
        return {**out, "status": "already-there",
                "bytes": src.stat().st_size if src.is_file() else 0}
    if not src.is_file():
        raise IndexMoveError(f"no index at {src}")
    size = src.stat().st_size
    out["bytes"] = size
    left = free_bytes(dest_dir) - size
    if left < min_free_after_gb * GIB:
        raise IndexMoveError(f"{dest_dir} would be left with {left / GIB:.1f} GiB "
                             f"(< {min_free_after_gb:g})")
    if not apply:
        return {**out, "status": "planned"}

    db = sqlite3.connect(str(src), timeout=60)
    try:
        busy, _log, _done = db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    finally:
        db.close()
    if busy:
        raise IndexMoveError(f"checkpoint busy: a writer holds {src}; try again later")
    before = _facts(src)

    dest_dir.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        prev = dest.with_name("files.db.prev-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
        dest.rename(prev)
        out["kept_previous"] = str(prev)
    partial = dest.with_name("files.db.partial")
    shutil.copyfile(src, partial)
    os.replace(partial, dest)

    if dest.stat().st_size != src.stat().st_size or _facts(dest) != before:
        raise IndexMoveError(f"verify failed: {src} {before} vs {dest} {_facts(dest)}; "
                             "the old index is untouched")
    home = cat.with_name("files.db")
    if os.path.normcase(str(dest.resolve())) == os.path.normcase(str(home.resolve())):
        pointer.unlink(missing_ok=True)    # moved back home: the sibling is the index again
        out["pointer"] = None
    else:
        pointer.write_text(dest.as_posix() + "\n", encoding="utf-8")
    for p in (src, src.with_name(src.name + "-wal"), src.with_name(src.name + "-shm")):
        if p.exists():
            p.unlink()
    return {**out, "status": "moved", "rows": before[0], "seq": before[1]}


def main(argv: Optional[list] = None) -> int:
    """``python -m awstorage.index_move --to DIR [--plan] [--min-free-after-gb N]``.

    Exit 0 moved / planned / already there, 1 refused (nothing deleted), 2 bad arguments."""
    import argparse  # noqa: PLC0415
    import json  # noqa: PLC0415

    ap = argparse.ArgumentParser(prog="python -m awstorage.index_move",
                                 description=__doc__.split("\n", 1)[0])
    ap.add_argument("--to", required=True, help="directory that will hold files.db")
    ap.add_argument("--catalog", help="catalog whose index moves (default: the default)")
    ap.add_argument("--min-free-after-gb", type=float, default=0.0,
                    help="refuse when the destination drive would keep less than this")
    ap.add_argument("--plan", action="store_true", help="check only, touch nothing")
    a = ap.parse_args(argv)
    try:
        out = move_index(a.to, catalog=a.catalog, min_free_after_gb=a.min_free_after_gb,
                         apply=not a.plan)
    except IndexMoveError as exc:
        print(json.dumps({"status": "refused", "detail": str(exc)}))
        return 1
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
