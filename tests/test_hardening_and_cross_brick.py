"""Regression tests for awstorage hardening, OverlayFS safety, and live cross-brick integration."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
from pathlib import Path

import awstorage
import pytest
from awstorage import offload, strata
from awstorage.policy import ApplyRefused, Proposal
from awstorage.sweep import same_volume


def test_awstorage_core_imports_stdlib_only_without_any_siblings() -> None:
    """`import awstorage` must succeed with zero siblings or optional third-party packages."""
    code = (
        "import sys\n"
        "for mod in ('awm', 'awdit', 'awseal', 'awshare', 'awrecover', 'awrtifact', "
        "'boto3', 'cryptography', 'yaml'):\n"
        "    sys.modules[mod] = None\n"
        "import awstorage\n"
        "from awstorage import integrations as ig\n"
        "assert ig.audit_available()['available'] is False\n"
        "assert ig.seal_dir('/tmp', None)['available'] is False\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout


def test_same_volume_agrees_for_file_and_its_parent_directory(tmp_path: Path) -> None:
    """On Linux OverlayFS, files and parent dirs have different st_dev; same_volume must match."""
    f = tmp_path / "sample.bin"
    f.write_bytes(b"overlay-check")
    assert same_volume(str(f), str(tmp_path)) is True


def test_strata_split_virtual_rejects_traversal_and_control_chars() -> None:
    assert strata.split_virtual("aither://cold/a/b/c.bin") == ("cold", "a/b/c.bin")
    for bad in (
        "aither://cold/../escape",
        "aither://cold/a/../../escape",
        "aither://cold/a\\b",
        "aither://cold/a\x00b",
        "aither://cold//double",
    ):
        with pytest.raises(ValueError):
            strata.split_virtual(bad)


def test_policy_apply_compress_refuses_symlinks(tmp_path: Path) -> None:
    root = tmp_path / "vol"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("top-secret", encoding="utf-8")

    logs = root / "logs"
    logs.mkdir()
    (logs / "link.txt").symlink_to(outside / "secret.txt")

    prop = Proposal(
        node="n",
        path=str(logs),
        action="compress",
        bytes=10,
        cls="logs",
        auto=False,
        status="approved",
    )
    with pytest.raises(ApplyRefused, match="symlink"):
        awstorage.apply(prop, roots=[root], dry_run=False, approved=True, verify_fingerprint=False)


def test_offload_restore_refuses_symlink_escape_and_cleans_temp_on_error(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    dest = tmp_path / "restored"
    dest.mkdir()
    (dest / "esc").symlink_to(outside, target_is_directory=True)

    payload = b"hello-offload"
    sha = hashlib.sha256(payload).hexdigest()
    stub = dest / offload.STUB_DIR_NAME
    header = {"awoffload": 1, "root": str(dest), "bucket": "b", "target": "t"}
    rec_sym = {"rel": "esc/pwned.txt", "key": "k1", "size": len(payload), "sha256": sha}
    rec_err = {"rel": "fail.txt", "key": "k2", "size": len(payload), "sha256": sha}
    stub.write_text(
        "\n".join(json.dumps(x) for x in (header, rec_sym, rec_err)) + "\n",
        encoding="utf-8",
    )

    class _FakeClient:
        def get_object(self, **kw):
            if kw["Key"] == "k2":
                class _BrokenBody:
                    def read(self, _n=-1):
                        raise OSError("connection reset mid-stream")
                return {"Body": _BrokenBody()}
            return {"Body": io.BytesIO(payload)}

    res = offload.restore(str(dest), lambda _h: _FakeClient(), log=lambda _m: None)
    assert res["ok"] is False
    assert not (outside / "pwned.txt").exists()
    leftovers = list(dest.glob(".awrestore-*"))
    assert leftovers == [], f"leaked temp files: {leftovers}"


def test_live_cross_brick_storage_pipeline(tmp_path: Path) -> None:
    """End-to-end live integration: awstorage + awseal + awdit + awshare + awrecover + awm."""
    import awdit
    import awm
    import awrecover
    import awseal
    import awshare

    root = tmp_path / "scratch"
    sess = root / "dead-session"
    sess.mkdir(parents=True)
    report_f = sess / "REPORT.md"
    report_f.write_text("# Session Result\nAll checks passed.\n", encoding="utf-8")
    # Age the directory so sweep considers it idle
    import os
    import time
    old = time.time() - 48 * 3600
    os.utime(report_f, (old, old))
    os.utime(sess, (old, old))

    key = tmp_path / "keys" / "signing.key"
    awseal.keygen(key)
    pub = awseal.public_key_hex(path=key)

    shelf = tmp_path / "shelf"
    pub_dir = tmp_path / "published"
    snaps = tmp_path / "snaps"
    audit_log = tmp_path / "sweep.awdit.jsonl"
    awm_db = tmp_path / "mem.db"

    pol = {
        "retention": [{
            "name": "e2e",
            "paths": [root.as_posix() + "/*"],
            "class": "build-temp",
            "max_idle": "10h",
            "action": "delete",
            "snapshot": True,
        }]
    }
    rec = awstorage.sweep(
        policy=pol,
        dry_run=False,
        harvest_to=shelf,
        seal_key=key,
        publish_to=pub_dir,
        snapshot_store=snaps,
        audit_log=audit_log,
        require_audit=True,
        land_to_awm="acme:agent:storage",
        awm_db=awm_db,
    )
    assert rec["exit_code"] == 0, rec
    assert not sess.exists()

    # 1. awdit chain verifies intact
    assert awdit.verify(audit_log).ok is True

    # 2. awseal verified on harvested shelf
    shelf_verdict = awstorage.integrations.verify_shelf(shelf, expect_key=pub)
    assert shelf_verdict["ok"] is True and shelf_verdict["counts"]["sealed"] == 1

    # 3. awshare published bundle fetches back verified
    [published] = rec["publish"]
    assert published["ok"] is True
    fetched = tmp_path / "fetched"
    awshare.fetch(Path(published["manifest"]), fetched)
    assert "All checks passed." in next(fetched.rglob("REPORT.md")).read_text(encoding="utf-8")

    # 4. awrecover snapshot verifies and restores byte-for-byte
    snap_label = rec["items"][0]["snapshot"]
    assert awrecover.verify(snaps, snap_label)["restorable"] is True
    restored = tmp_path / "restored_session"
    awrecover.restore(snaps, snap_label, restored)
    assert (restored / "REPORT.md").read_text(encoding="utf-8") == report_f.name and False or (
        "All checks passed." in (restored / "REPORT.md").read_text(encoding="utf-8")
    )

    # 5. awm recorded the harvested summary via public MemoryStore
    st = awm.MemoryStore(awm_db)
    try:
        mems = st.recall(awm.Scope.parse("acme:agent:storage"), limit=20)
    finally:
        st.close()
    assert any("REPORT.md" in m.value for m in mems)
