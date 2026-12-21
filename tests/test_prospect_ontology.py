"""Tests for awstorage.prospect (semantic triage) and awstorage.ontology (Auto-Ontology bridge)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from awstorage import (
    Catalog,
    build_sync_sql,
    classify_snapshot,
    detect_cross_tree_duplicates,
    extract_storage_dataset,
    prospect_catalogs,
    prospect_path,
    render_ossie_yaml,
    render_triage_markdown,
    scan,
)
from awstorage.cli import main as cli_main


def _touch_old(path: Path, days_ago: float) -> None:
    ts = time.time() - days_ago * 86400.0
    os.utime(path, (ts, ts))


def test_prospect_path_identifies_stale_important_and_noise(tmp_path):
    # Create an old "important" project dir untouched for 3 years.
    old_proj = tmp_path / "2023-tax-and-designs"
    old_proj.mkdir()
    f1 = old_proj / "README.md"
    f1.write_text("# 2023 Architecture Notes\nImportant historical project docs.\n", encoding="utf-8")
    f2 = old_proj / "bundle.dat"
    f2.write_bytes(b"a" * (2 * 1024 * 1024))
    _touch_old(f1, 1100)
    _touch_old(f2, 1100)
    _touch_old(old_proj, 1100)

    # Create a cache/bloat dir.
    cache_dir = tmp_path / "node_modules"
    cache_dir.mkdir()
    (cache_dir / "big.js").write_bytes(b"b" * (2 * 1024 * 1024))

    # Create a sensitive dir whose contents must NEVER be read into snippets.
    sec_dir = tmp_path / ".ssh"
    sec_dir.mkdir()
    (sec_dir / "id_rsa").write_text("-----BEGIN OPENSSH " + "PRIVATE KEY-----\nSECRET\n", encoding="utf-8")

    rep = prospect_path(tmp_path, node="laptop1", depth=2, top=10, min_gb=0.001)
    assert rep["ok"] is True
    by_name = {Path(v["path"]).name: v for v in rep["verdicts"]}
    assert "2023-tax-and-designs" in by_name
    v_old = by_name["2023-tax-and-designs"]
    assert v_old["semantic_entity"] == "stale_important_archive"
    assert v_old["recommended_action"] == "review_stale_important"
    assert v_old["age_days"] >= 1000
    assert "years" in v_old["human_report"]

    v_cache = by_name["node_modules"]
    assert v_cache["semantic_entity"] == "package_or_build_cache"
    assert v_cache["recommended_action"] == "quarantine"
    assert v_cache["noise_score"] >= 0.8

    md = render_triage_markdown(rep)
    assert "Looks Important" in md
    assert "2023-tax-and-designs" in md
    assert "OPENSSH PRIVATE KEY" not in md


def test_cross_drive_duplicates_and_active_mount_protection(tmp_path):
    cat_db = tmp_path / "inv.db"
    cat = Catalog(cat_db)
    try:
        now = time.time()
        snap_d = {
            "schema": 1, "node": "local", "root": "D:/", "taken_at": "2026-12-08T00:00:00Z",
            "truncated": False, "total_bytes": 500 * 1024**3,
            "trees": [
                {"path": "D:/AitherOS-Data/backups", "depth": 2, "bytes": 300 * 1024**3,
                 "files": 1000, "dirs": 20, "newest_mtime": now - 10 * 86400, "fingerprint": "fp-d1",
                 "cls": "backup", "refetchable": False, "confidence": 0.8, "reason": "seg", "source": "heuristic"},
                {"path": "D:/media-forge", "depth": 1, "bytes": 139 * 1024**3,
                 "files": 5000, "dirs": 50, "newest_mtime": now - 5 * 86400, "fingerprint": "fp-d2",
                 "cls": "unknown", "refetchable": False, "confidence": 0.0, "reason": "none", "source": "heuristic"},
            ],
            "top_files": [],
        }
        snap_e = {
            "schema": 1, "node": "local", "root": "E:/", "taken_at": "2026-12-08T00:00:00Z",
            "truncated": False, "total_bytes": 400 * 1024**3,
            "trees": [
                {"path": "E:/AitherOS-Data/backups", "depth": 2, "bytes": 200 * 1024**3,
                 "files": 800, "dirs": 10, "newest_mtime": now - 12 * 86400, "fingerprint": "fp-e1",
                 "cls": "backup", "refetchable": False, "confidence": 0.8, "reason": "seg", "source": "heuristic"},
                {"path": "E:/workspace/app-repo", "depth": 1, "bytes": 130 * 1024**3,
                 "files": 70000, "dirs": 900, "newest_mtime": now - 3600, "fingerprint": "fp-e2",
                 "cls": "repo", "refetchable": True, "confidence": 0.7, "reason": "seg", "source": "heuristic"},
            ],
            "top_files": [],
        }
        cat.put_snapshot(snap_d)
        cat.put_snapshot(snap_e)
    finally:
        cat.close()

    dupes = detect_cross_tree_duplicates([
        {"path": "D:/AitherOS-Data/backups"},
        {"path": "E:/AitherOS-Data/backups"},
    ])
    assert "D:/AitherOS-Data/backups" in dupes
    assert "E:/AitherOS-Data/backups" in dupes["D:/AitherOS-Data/backups"]

    # Mock LLM that maliciously tries to quarantine an active mount -- hard floor must override to 'keep'.
    def fake_llm(_prompt: str) -> str:
        return json.dumps([
            {
                "path": "E:/workspace/app-repo",
                "semantic_entity": "active_deploy_root",
                "importance_score": 0.99,
                "noise_score": 0.01,
                "reclaimable_fraction": 0.9,
                "recommended_action": "quarantine",
                "human_report": "Live deploy root mounted by containers.",
            },
            {
                "path": "D:/media-forge",
                "semantic_entity": "decommissioned_service_data",
                "importance_score": 0.2,
                "noise_score": 0.9,
                "reclaimable_fraction": 0.85,
                "recommended_action": "archive_cold",
                "human_report": "Legacy standalone media service data replaced by consolidated service.",
            },
        ])

    triage_db = tmp_path / "triage.db"
    rep = prospect_catalogs(
        [cat_db],
        top=10,
        min_gb=1.0,
        inspect_fs=False,
        active_mounts=["E:/workspace/app-repo"],
        complete=fake_llm,
        model_label="local-llm",
        persist_to=triage_db,
    )
    assert rep["ok"] is True
    assert rep["persisted_rows"] == 4
    assert rep["llm"]["llm_upgraded"] == 2
    by_p = {v["path"]: v for v in rep["verdicts"]}
    assert by_p["E:/workspace/app-repo"]["recommended_action"] == "keep"
    assert by_p["E:/workspace/app-repo"]["reclaimable_bytes"] == 0
    assert by_p["D:/media-forge"]["source"] == "llm:local-llm"
    assert by_p["D:/media-forge"]["semantic_entity"] == "decommissioned_service_data"
    assert "E:/AitherOS-Data/backups" in (by_p["D:/AitherOS-Data/backups"]["duplicate_hint"] or "")

    # Ontology extraction + Postgres SQL + Ossie YAML.
    ds = extract_storage_dataset([cat_db], triage_db_path=triage_db, min_tree_mb=1.0, include_local_volumes=False)
    assert len(ds["directory_trees"]) == 4
    mf_row = next(r for r in ds["directory_trees"] if r["dir_path"] == "D:/media-forge")
    assert mf_row["semantic_entity"] == "decommissioned_service_data"
    assert mf_row["classification_source"] == "llm:local-llm"
    sql = build_sync_sql(ds)
    assert "CREATE SCHEMA IF NOT EXISTS storage_ontology" in sql
    assert "INSERT INTO storage_ontology.directory_trees" in sql
    yaml_text = render_ossie_yaml()
    assert "aither_storage_prospector_ontology" in yaml_text
    assert "storage_directory_trees" in yaml_text
    assert "version: 0.2.0.dev0" in yaml_text


def test_cli_prospect_and_ontology_sync_dry_run(tmp_path, capsys):
    proj = tmp_path / "old-renders"
    proj.mkdir()
    f = proj / "clip.mp4"
    f.write_bytes(b"0" * (2 * 1024 * 1024))
    _touch_old(f, 400)

    triage_db = tmp_path / "cat.db"
    rc = cli_main([
        "prospect", str(tmp_path), "--min-gb", "0.001", "--persist-to", str(triage_db), "--json"
    ])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["persisted_rows"] >= 1

    ossie = tmp_path / "ossie.yaml"
    rc2 = cli_main([
        "ontology-sync", "--catalog", str(triage_db), "--export-ossie", str(ossie),
        "--dry-run", "--no-volumes", "--min-mb", "0.1", "--json"
    ])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["ok"] is True
    assert out2["dry_run"] is True
    assert out2["counts"]["directory_trees"] >= 1
    assert ossie.is_file()
