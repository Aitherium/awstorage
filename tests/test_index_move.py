"""awstorage.index_move: move files.db, verify, leave files.db.location, delete only after.

#20034 (2026-12-03): the host move that took C: from 30 to 43 GB free was a scratch script;
this is the lane, so the next move is the same verified sequence.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from awstorage import files as fx
from awstorage import index_move as im


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    monkeypatch.delenv("AWSTORAGE_FILES_DB", raising=False)
    monkeypatch.delenv("AWSTORAGE_CATALOG", raising=False)


def _index(tmp_path: Path, n: int = 3) -> Path:
    """A catalog dir holding a real files.db with `n` scanned files."""
    cat = tmp_path / "home" / "catalog.db"
    cat.parent.mkdir(parents=True)
    root = tmp_path / "root"
    root.mkdir()
    for i in range(n):
        (root / f"f{i}.txt").write_text("x" * (i + 1), encoding="utf-8")
    db = fx.open_index(cat.with_name("files.db"))
    try:
        fx.scan_files(db, [root], node="n1", hash_mode="none")
    finally:
        db.close()
    return cat


def _rows(path: Path) -> int:
    return im._facts(path)[0]


def test_move_verifies_points_and_removes_the_old_copy(tmp_path):
    cat = _index(tmp_path)
    old = cat.with_name("files.db")
    rows = _rows(old)
    dest = tmp_path / "other" / "awstorage"
    out = im.move_index(dest, catalog=cat)
    assert out["status"] == "moved" and out["rows"] == rows
    assert not old.exists()
    assert not old.with_name("files.db-wal").exists()
    assert (cat.parent / fx.INDEX_POINTER).read_text(encoding="utf-8").strip() == \
        (dest / "files.db").as_posix()
    assert fx.default_index_path(cat) == Path((dest / "files.db").as_posix())
    assert _rows(dest / "files.db") == rows


def test_a_second_run_is_already_there(tmp_path):
    cat = _index(tmp_path)
    dest = tmp_path / "other"
    im.move_index(dest, catalog=cat)
    assert im.move_index(dest, catalog=cat)["status"] == "already-there"


def test_an_existing_destination_index_is_kept_not_overwritten(tmp_path):
    cat = _index(tmp_path)
    dest = tmp_path / "other"
    dest.mkdir()
    (dest / "files.db").write_bytes(b"stale")
    out = im.move_index(dest, catalog=cat)
    assert out["kept_previous"] and Path(out["kept_previous"]).read_bytes() == b"stale"


def test_moving_back_home_removes_the_pointer(tmp_path):
    cat = _index(tmp_path)
    rows = _rows(cat.with_name("files.db"))
    im.move_index(tmp_path / "other", catalog=cat)
    out = im.move_index(cat.parent, catalog=cat)
    assert out["status"] == "moved" and out["pointer"] is None
    assert not (cat.parent / fx.INDEX_POINTER).exists()
    assert _rows(cat.with_name("files.db")) == rows


def test_plan_touches_nothing(tmp_path):
    cat = _index(tmp_path)
    out = im.move_index(tmp_path / "other", catalog=cat, apply=False)
    assert out["status"] == "planned"
    assert cat.with_name("files.db").exists()
    assert not (tmp_path / "other").exists()
    assert not (cat.parent / fx.INDEX_POINTER).exists()


def test_refuses_when_the_destination_would_fall_below_its_floor(tmp_path):
    cat = _index(tmp_path)
    with pytest.raises(im.IndexMoveError, match="would be left with"):
        im.move_index(tmp_path / "other", catalog=cat, min_free_after_gb=40,
                      free_bytes=lambda _p: 10 * im.GIB)
    assert cat.with_name("files.db").exists()


def test_refuses_when_there_is_no_index(tmp_path):
    cat = tmp_path / "empty" / "catalog.db"
    cat.parent.mkdir()
    with pytest.raises(im.IndexMoveError, match="no index"):
        im.move_index(tmp_path / "other", catalog=cat)


def test_a_verify_mismatch_keeps_the_old_index(tmp_path, monkeypatch):
    cat = _index(tmp_path)
    real = im._facts
    monkeypatch.setattr(im, "_facts", lambda p: (0, "x") if "other" in str(p) else real(p))
    with pytest.raises(im.IndexMoveError, match="verify failed"):
        im.move_index(tmp_path / "other", catalog=cat)
    assert cat.with_name("files.db").exists()
    assert not (cat.parent / fx.INDEX_POINTER).exists()


def test_main_prints_a_receipt_and_exits_1_on_refusal(tmp_path, capsys):
    cat = _index(tmp_path)
    assert im.main(["--to", str(tmp_path / "o"), "--catalog", str(cat), "--plan"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "planned"
    empty = tmp_path / "e" / "catalog.db"
    empty.parent.mkdir()
    assert im.main(["--to", str(tmp_path / "o"), "--catalog", str(empty)]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "refused"
