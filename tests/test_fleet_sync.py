"""Tests for awstorage.fleet_sync (AitherStrata + AitherNexus integration)."""

from __future__ import annotations

from awstorage.fleet_sync import (
    search_nexus_storage,
    strata_archive_uri_for,
    sync_triage_to_nexus,
    sync_triage_to_strata,
)


def _sample_report():
    return {
        "ok": True,
        "triaged_at": "2026-12-08T16:00:00+00:00",
        "estimated_reclaimable_bytes": 132 * 1024**3,
        "verdicts": [
            {
                "node": "local",
                "root": "D:/",
                "path": "D:/media-forge/data",
                "bytes": 132 * 1024**3,
                "files": 268296,
                "age_days": 1.0,
                "heuristic_cls": "unknown",
                "semantic_entity": "decommissioned_service_data",
                "importance_score": 0.4,
                "noise_score": 0.85,
                "reclaimable_bytes": 66 * 1024**3,
                "recommended_action": "archive_cold",
                "human_report": "Legacy standalone media service data (contains doc-project & video-renders). Archive cold.",
                "context": {"subdirs": ["doc-project", "video-renders", "derived"]},
                "source": "llm:local-llm",
            },
            {
                "node": "local",
                "root": "C:/",
                "path": "C:/Users/alice/.ssh/keys",
                "bytes": 1024,
                "files": 2,
                "age_days": 5.0,
                "heuristic_cls": "service-state",
                "semantic_entity": "service_state_protected",
                "importance_score": 1.0,
                "noise_score": 0.0,
                "reclaimable_bytes": 0,
                "recommended_action": "keep",
                "human_report": "Contains sk-1234567890abcdefghijklmnop123456 secret token",
                "context": {},
                "source": "heuristic+context",
            },
        ],
    }


def test_strata_archive_uri_and_sync_redaction():
    assert strata_archive_uri_for("local", "D:/media-forge/data") == "aither://cold/prospector-archive/local/D/media-forge/data"
    calls = []

    def fake_send(method, url, body=None, headers=None, ca_bundle=None, timeout_s=30.0):
        calls.append((method, url, body, headers))
        return 200, {"success": True, "entries_written": len((body or {}).get("items", []))}

    res = sync_triage_to_strata(
        _sample_report(),
        strata_url="https://127.0.0.1:8136",
        internal_key="test-key",
        transport=fake_send,
    )
    assert res["ok"] is True
    assert res["total_items_pushed"] == 2
    audit_call = calls[0]
    assert audit_call[1].endswith("/strata/audit/inventory/local")
    items = audit_call[2]["items"]
    assert items[0]["classification"] == "ARCHIVABLE"
    assert items[0]["metadata"]["strata_archive_uri"].startswith("aither://cold/prospector-archive/")
    # Sensitive path redacted and secret scrubbed!
    assert items[1]["classification"] == "PROTECTED"
    assert "[redacted]" in items[1]["path"]
    assert "sk-1234567890" not in items[1]["classification_reason"]
    assert "[REDACTED_SECRET]" in items[1]["classification_reason"]
    assert res["manifests"]["latest-triage.json"]["verified"] is True
    assert res["manifests"]["latest-report.md"]["verified"] is True


def test_nexus_sync_and_search():
    ingested_bodies = []

    search_bodies = []

    def fake_send(method, url, body=None, headers=None, ca_bundle=None, timeout_s=30.0):
        if url.endswith("/ingest"):
            ingested_bodies.append(body)
            return 200, {"document_id": f"doc-{len(ingested_bodies)}"}
        if url.endswith("/search"):
            search_bodies.append(body)
            return 200, {"results": [{"title": ingested_bodies[0]["title"], "score": 0.91}]}
        return 404, {}

    res = sync_triage_to_nexus(_sample_report(), nexus_url="http://127.0.0.1:8122", transport=fake_send)
    assert res["ok"] is True
    assert res["ingested"] == 2
    assert ingested_bodies[0]["source_type"] == "api"
    assert "sk-1234567890" not in ingested_bodies[1]["content"]
    assert "aither://cold/prospector-archive/local/D/media-forge/data" in ingested_bodies[0]["content"]

    sr = search_nexus_storage("video-renders media archive", nexus_url="http://127.0.0.1:8122", transport=fake_send)
    assert sr["ok"] is True
    assert sr["count"] == 1
    assert search_bodies[0]["filters"] == {"tenant_id": "platform"}
