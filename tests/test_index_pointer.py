"""files.db.location: a pointer beside the catalog names where the file index was moved.

#20034 (2026-12-03): the 13.9 GB files.db sat in ~/.aither/awstorage on C:, which stayed under
its 40 GiB floor for two months. The index moves to another drive; every process that
resolves the default path -- including ones started before AWSTORAGE_FILES_DB was set --
must follow the move instead of re-creating an empty index on C:.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from awstorage import files as fx


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    monkeypatch.delenv("AWSTORAGE_FILES_DB", raising=False)
    monkeypatch.delenv("AWSTORAGE_CATALOG", raising=False)


def _catalog(tmp_path: Path) -> Path:
    d = tmp_path / "awstorage"
    d.mkdir()
    return d / "catalog.db"


def test_no_pointer_is_the_sibling(tmp_path):
    cat = _catalog(tmp_path)
    assert fx.default_index_path(cat) == cat.with_name("files.db")


def test_pointer_wins_over_the_sibling(tmp_path):
    cat = _catalog(tmp_path)
    moved = tmp_path / "other-drive" / "files.db"
    (cat.parent / fx.INDEX_POINTER).write_text(f"{moved}\n", encoding="utf-8")
    assert fx.default_index_path(cat) == moved


def test_pointer_is_read_for_the_default_catalog(tmp_path, monkeypatch):
    cat = _catalog(tmp_path)
    monkeypatch.setenv("AWSTORAGE_CATALOG", str(cat))
    moved = tmp_path / "d" / "files.db"
    (cat.parent / fx.INDEX_POINTER).write_text(str(moved), encoding="utf-8")
    assert fx.default_index_path() == moved


def test_env_still_wins_with_no_explicit_catalog(tmp_path, monkeypatch):
    cat = _catalog(tmp_path)
    monkeypatch.setenv("AWSTORAGE_CATALOG", str(cat))
    (cat.parent / fx.INDEX_POINTER).write_text(str(tmp_path / "p.db"), encoding="utf-8")
    monkeypatch.setenv("AWSTORAGE_FILES_DB", str(tmp_path / "env.db"))
    assert fx.default_index_path() == tmp_path / "env.db"


@pytest.mark.parametrize("text", ["", "   \n", "relative/files.db"])
def test_blank_or_relative_pointer_falls_back(tmp_path, text):
    cat = _catalog(tmp_path)
    (cat.parent / fx.INDEX_POINTER).write_text(text, encoding="utf-8")
    assert fx.default_index_path(cat) == cat.with_name("files.db")


def test_open_index_follows_the_pointer(tmp_path):
    cat = _catalog(tmp_path)
    moved = tmp_path / "moved" / "files.db"
    (cat.parent / fx.INDEX_POINTER).write_text(str(moved), encoding="utf-8")
    db = fx.open_index(fx.default_index_path(cat))
    db.close()
    assert moved.is_file()
    assert not cat.with_name("files.db").exists()
