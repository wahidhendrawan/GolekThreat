"""End-to-end: YAML playbook -> scheduled tick -> Elasticsearch -> evidence -> findings import."""

from __future__ import annotations

from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from golekthreat.config import settings
from golekthreat.db import get_db
from golekthreat.main import app
from golekthreat.models import HuntSchedule

AUTH = {"Authorization": f"Bearer {settings.golek_api_token}"}

YAML_PLAYBOOK = {
    "slug": "gt-e2e-admin-share",
    "title": "Admin Share Hunt (YAML)",
    "hypothesis": "An attacker may stage tooling over admin shares.",
    "severity": "high",
    "tactic": "Lateral Movement",
    "technique": "SMB/Windows Admin Shares",
    "technique_id": "T1021.002",
    "data_sources": "Windows Security logs, SMB telemetry",
    "expected_evidence": "C$ and ADMIN$ access from unusual hosts.",
    "false_positives": "Software deployment and backup jobs.",
    "response": "Validate the account and isolate the source host.",
    "steps": [
        {"title": "Find admin share access", "instruction": "Search C$ and ADMIN$ access."},
        {"title": "Validate the account", "instruction": "Check the source host and account."},
    ],
    "queries": [
        {"platform": "Elastic", "query": "event.category:network and file.path:(*\\\\C$\\\\*)"},
        {"platform": "KQL", "query": "DeviceProcessEvents | take 1"},
    ],
}


@pytest.fixture()
def client(db: Session) -> Generator[TestClient, None, None]:
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_yaml_playbook_to_scheduled_elastic_hunt_to_evidence_and_findings_import(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, db: Session
) -> None:
    from fake_elastic import FakeElasticServer, hit, search_response
    from test_findings_import import CRITICAL_ID, make_bundle

    hits = [
        hit(
            doc_id=f"e2e-doc-{index}",
            source={
                "@timestamp": f"2026-12-24T09:0{index}:00Z",
                "event": {"category": "network"},
                "file": {"path": "\\\\fileserver\\C$\\tools\\stage.exe"},
                "user": {"name": "svc-backup"},
                "message": f"admin share access {index}",
            },
        )
        for index in range(1, 5)
    ]
    with FakeElasticServer(response=search_response(hits, total=120, took=9)) as server:
        for key, value in {
            "golek_elastic_url": server.url,
            "golek_elastic_allowed_hosts": server.host_entry,
            "golek_elastic_api_key": "e2e-elastic-key",
            "golek_elastic_index": "logs-*",
            "golek_elastic_timestamp_field": "@timestamp",
            "golek_elastic_timeout_seconds": 2.0,
            "golek_elastic_max_results": 50,
            "golek_elastic_max_response_bytes": 200_000,
            "golek_elastic_max_queries_per_run": 5,
            "golek_elastic_max_query_chars": 1_000,
        }.items():
            monkeypatch.setattr(settings, key, value)

        # 1. Import a playbook through the existing YAML interchange.
        yaml_text = yaml.safe_dump({"version": 1, "playbooks": [YAML_PLAYBOOK]}, sort_keys=False)
        imported = client.post(
            "/playbooks/import",
            json={"yaml": yaml_text, "on_conflict": "fail"},
            headers=AUTH,
        )
        assert imported.status_code == 200, imported.text
        assert imported.json()["created"] == 1
        [playbook] = client.get("/playbooks", headers=AUTH).json()
        assert playbook["slug"] == YAML_PLAYBOOK["slug"]

        # 2. Schedule the YAML playbook. It picks up the Elasticsearch query and ignores KQL.
        created = client.post(
            "/schedules",
            json={
                "playbook_id": playbook["id"],
                "name": "E2E admin share schedule",
                "cron": "*/5 * * * *",
                "timezone": "+07:00",
                "analyst": "Scheduled Analyst",
                "scope": "File servers in the Jakarta office",
                "index_pattern": "logs-security",
                "lookback_hours": 6,
                "max_results": 3,
                "enabled": True,
            },
            headers=AUTH,
        )
        assert created.status_code == 201, created.text
        schedule = created.json()
        assert schedule["timezone"] == "+07:00"

        # 3. Simulate cron reaching the slot and a worker tick.
        row = db.get(HuntSchedule, schedule["id"])
        assert row is not None
        row.next_run_at = datetime.now(UTC) - timedelta(minutes=1)
        db.commit()
        tick = client.post("/schedules/tick", headers=AUTH)
        assert tick.status_code == 200, tick.text
        body = tick.json()
        assert body["ran"] == 1
        [run] = body["runs"]
        assert run["trigger"] == "scheduled"
        assert run["status"] == "completed"
        assert run["queries_executed"] == 1
        assert run["matched_total"] == 120
        assert run["evidence_created"] == 3  # max_results cap, newest hits first
        session_id = run["session_id"]
        assert session_id is not None

        # 4. The evidence is attached to the hunt session and the run is in history.
        session = client.get(f"/sessions/{session_id}", headers=AUTH).json()
        assert session["status"] == "completed"
        assert session["title"] == "Hunt: Admin Share Hunt (YAML) (E2E admin share schedule)"
        assert session["analyst"] == "Scheduled Analyst"
        assert session["scope"] == "File servers in the Jakarta office"
        assert [item["artifact_ref"] for item in session["evidence"]] == [
            "elasticsearch://logs-security/e2e-doc-1",
            "elasticsearch://logs-security/e2e-doc-2",
            "elasticsearch://logs-security/e2e-doc-3",
        ]
        assert "admin share access 1" in session["evidence"][0]["note"]
        assert "now-6h" not in session["evidence"][0]["note"]
        assert "lookback: 6h" in session["evidence"][0]["note"]

        history = client.get(f"/schedules/{schedule['id']}/runs", headers=AUTH).json()
        assert [item["id"] for item in history] == [run["id"]]
        assert client.get(f"/runs/{run['id']}", headers=AUTH).json()["evidence_created"] == 3

        [request] = server.requests
        assert request["path"] == (
            "/logs-security/_search?ignore_unavailable=true&allow_no_indices=true"
        )
        assert request["body"]["size"] == 3
        assert request["body"]["query"]["bool"]["filter"] == [
            {"range": {"@timestamp": {"gte": "now-6h", "lte": "now"}}}
        ]
        assert request["body"]["query"]["bool"]["must"] == [
            {"query_string": {"query": YAML_PLAYBOOK["queries"][0]["query"]}}
        ]
        assert request["headers"]["Authorization"] == "ApiKey e2e-elastic-key"

        # 5. Cross-tool P1: import a security-findings v0.1 bundle as more evidence.
        findings_import = client.post(
            f"/sessions/{session_id}/evidence/import",
            json={"bundle": make_bundle()},
            headers=AUTH,
        )
        assert findings_import.status_code == 200, findings_import.text
        assert findings_import.json()["created"] == 2
        assert findings_import.json()["skipped"] == 0

        combined = client.get(f"/sessions/{session_id}", headers=AUTH).json()
        assert len(combined["evidence"]) == 5
        refs = [item["artifact_ref"] for item in combined["evidence"]]
        assert refs == [
            "elasticsearch://logs-security/e2e-doc-1",
            "elasticsearch://logs-security/e2e-doc-2",
            "elasticsearch://logs-security/e2e-doc-3",
            f"security-findings:{CRITICAL_ID}",
            "security-findings:kalascan:discord-webhook:877f64bee08e",
        ]

        # 6. Both report formats carry the automated evidence and the imported finding.
        markdown = client.get(f"/sessions/{session_id}/report.md", headers=AUTH).text
        assert "Elasticsearch: logs-security/e2e-doc-1" in markdown
        assert "admin share access 1" in markdown
        assert "[critical] Cloud Storage bucket IAM is not public" in markdown
        assert f"security-findings:{CRITICAL_ID}" in markdown
        html = client.get(f"/sessions/{session_id}/report.html", headers=AUTH).text
        assert "Elasticsearch: logs-security/e2e-doc-1" in html
        assert "[critical] Cloud Storage bucket IAM is not public" in html
        assert "public_members=allUsers" in html

        # 7. The schedule moved to the next slot instead of firing again.
        after = client.get(f"/schedules/{schedule['id']}", headers=AUTH).json()
        assert after["last_run_at"] is not None
        next_run = datetime.fromisoformat(after["next_run_at"])
        if next_run.tzinfo is None:
            next_run = next_run.replace(tzinfo=UTC)
        assert next_run > datetime.now(UTC) - timedelta(seconds=1)
        assert client.post("/schedules/tick", headers=AUTH).json()["ran"] == 0
