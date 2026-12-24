"""Import security-findings v0.1 bundles as hunt evidence (validation + mapping)."""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from golekthreat.config import settings
from golekthreat.db import get_db
from golekthreat.findings_io import (
    BundleValidationError,
    finding_artifact_ref,
    finding_title,
    findings_to_evidence,
    validate_bundle,
)
from golekthreat.main import app
from golekthreat.schemas import FINDINGS_IMPORT_MAX_CHARS, EvidenceCreate

AUTH = {"Authorization": f"Bearer {settings.golek_api_token}"}
PASSWORD = "correct-horse-battery"
PLAYBOOK = {
    "slug": "gt-findings-test",
    "title": "Findings Import Playbook",
    "hypothesis": "Third-party findings may point at exposed assets.",
    "tactic": "Discovery",
    "technique": "System Information Discovery",
    "technique_id": "T1082",
    "data_sources": "PagerWesi and KalaScan reports",
    "expected_evidence": "Validated findings tied to assets.",
    "false_positives": "Lab assets with accepted risk.",
    "response": "Triage each finding and assign an owner.",
    "steps": [{"title": "Review findings", "instruction": "Check each imported finding."}],
    "queries": [{"platform": "KQL", "query": "DeviceProcessEvents | take 1"}],
}

CRITICAL_ID = "pagerwesi:GCP-STORAGE-001:9f307acff009"
HIGH_ID = "kalascan:discord-webhook:877f64bee08e"
EVIDENCE_1 = "ev:f4252bfa14087763"
EVIDENCE_2 = "ev:ad395b062f53453a"
CONTENT_1 = "public_members=allUsers"
CONTENT_1_HASH = "sha256:" + hashlib.sha256(CONTENT_1.encode()).hexdigest()


def _text_record(text: str, *, url: str | None = None) -> dict:
    return {
        "schema_version": "0.1",
        "id": "ev:" + hashlib.sha256(text.encode()).hexdigest()[:16],
        "kind": "snippet",
        "source_tool": "ExampleScanner",
        "collected_at": "2026-12-24T00:00:00Z",
        "summary": "A snippet",
        "content": text,
        "asset": {"type": "file", "id": "src/app.py"},
        "hash": "sha256:" + hashlib.sha256(text.encode()).hexdigest(),
        "size_bytes": len(text.encode()),
    }


def make_bundle() -> dict:
    content_1 = "public_members=allUsers"
    content_2 = "// demo package script\nconst WEBHOOK = 'https://example.invalid/webhook';"
    return {
        "schema_version": "0.1",
        "generated_at": "2026-12-24T00:00:00Z",
        "source": {"tool": "PagerWesi", "version": "0.10.1"},
        "findings": [
            {
                "schema_version": "0.1",
                "id": CRITICAL_ID,
                "source": {
                    "tool": "PagerWesi",
                    "version": "0.10.1",
                    "url": "https://github.com/wahidhendrawan/PagerWesi",
                },
                "title": "Cloud Storage bucket IAM is not public",
                "description": "The bucket grants allUsers access.",
                "severity": "critical",
                "status": "open",
                "category": "configuration",
                "created_at": "2026-12-24T00:00:00Z",
                "asset": {
                    "type": "cloud_resource",
                    "id": "//storage.googleapis.com/example-assets",
                },
                "identifiers": {"control_id": "GCP-STORAGE-001"},
                "evidence": [EVIDENCE_1],
                "remediation": "Remove allUsers and allAuthenticatedUsers bucket IAM bindings.",
                "references": ["https://cloud.google.com/storage/docs/access-control"],
                "attributes": {"benchmark": "Project baseline v1", "changed": False},
            },
            {
                "schema_version": "0.1",
                "id": HIGH_ID,
                "source": {
                    "tool": "KalaScan",
                    "version": "1.27.0",
                    "url": "https://github.com/wahidhendrawan/KalaScan",
                },
                "title": "Discord Webhook",
                "severity": "high",
                "status": "triaged",
                "category": "malware",
                "created_at": "2026-12-24T10:23:54.660961Z",
                "asset": {
                    "type": "repository",
                    "id": "https://github.com/acme/demo-extension.git",
                    "name": "acme/demo-extension",
                    "location": "install.js:3",
                },
                "identifiers": {
                    "rule_id": "discord-webhook",
                    "cve": ["CVE-2026-12345"],
                    "cwe": ["CWE-798"],
                },
                "evidence": [EVIDENCE_2],
                "references": ["https://attack.mitre.org/techniques/T1567/004/"],
            },
        ],
        "evidence": [
            {
                "schema_version": "0.1",
                "id": EVIDENCE_1,
                "finding_id": CRITICAL_ID,
                "kind": "match",
                "source_tool": "PagerWesi",
                "collected_at": "2026-12-24T00:00:00Z",
                "summary": "GCP-STORAGE-001: public_members=allUsers",
                "content": content_1,
                "asset": {
                    "type": "cloud_resource",
                    "id": "//storage.googleapis.com/example-assets",
                },
                "reference": "//storage.googleapis.com/example-assets",
                "hash": "sha256:" + hashlib.sha256(content_1.encode()).hexdigest(),
                "size_bytes": len(content_1.encode()),
                "metadata": {"control_id": "GCP-STORAGE-001"},
            },
            {
                "schema_version": "0.1",
                "id": EVIDENCE_2,
                "finding_id": HIGH_ID,
                "kind": "snippet",
                "source_tool": "KalaScan",
                "collected_at": "2026-12-24T10:23:54.660961Z",
                "summary": "Discord Webhook at install.js:3",
                "content": content_2,
                "asset": {
                    "type": "file",
                    "id": "install.js",
                    "location": "install.js:3",
                },
                "reference": "install.js:3",
                "hash": "sha256:" + hashlib.sha256(content_2.encode()).hexdigest(),
                "size_bytes": len(content_2.encode()),
                "metadata": {"rule_id": "discord-webhook", "line_number": 3},
            },
        ],
        "summary": {
            "total": 2,
            "by_status": {
                "open": 1,
                "triaged": 1,
                "in_progress": 0,
                "resolved": 0,
                "accepted": 0,
                "false_positive": 0,
            },
            "by_severity": {
                "info": 0,
                "low": 0,
                "medium": 0,
                "high": 1,
                "critical": 1,
            },
        },
        "attributes": {"report_summary": {"findings": 2}},
    }


@pytest.fixture()
def client(db: Session) -> Generator[TestClient, None, None]:
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app)
    app.dependency_overrides.clear()


def _create_session(client: TestClient) -> dict:
    playbook = client.post("/playbooks", json=PLAYBOOK, headers=AUTH)
    assert playbook.status_code == 201, playbook.text
    session = client.post(
        "/sessions",
        json={
            "playbook_id": playbook.json()["id"],
            "analyst": "Analyst Test",
            "scope": "Cloud storage and demo repositories",
        },
        headers=AUTH,
    )
    assert session.status_code == 201, session.text
    return session.json()


def _import(client: TestClient, bundle: object, **options):
    return client.post(
        "/sessions/1/evidence/import",
        json={"bundle": bundle, **options},
        headers=AUTH,
    )


def _login(client: TestClient, username: str) -> dict[str, str]:
    response = client.post("/auth/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def test_validate_bundle_accepts_a_v01_bundle() -> None:
    bundle = validate_bundle(make_bundle())
    assert [finding.id for finding in bundle.findings] == [CRITICAL_ID, HIGH_ID]
    assert bundle.summary.total == 2


def test_mapping_builds_one_evidence_item_per_finding() -> None:
    bundle = validate_bundle(make_bundle())
    mapped = findings_to_evidence(bundle)
    assert len(mapped) == 2

    finding, first = mapped[0]
    assert (
        first.title == finding_title(finding) == "[critical] Cloud Storage bucket IAM is not public"
    )
    assert first.artifact_ref == finding_artifact_ref(finding) == f"security-findings:{CRITICAL_ID}"
    assert CRITICAL_ID in first.note
    assert "PagerWesi 0.10.1" in first.note
    assert "GCP-STORAGE-001" in first.note
    assert "bucket grants allUsers access" in first.note
    assert "Remove allUsers" in first.note
    assert "public_members=allUsers" in first.note
    assert CONTENT_1_HASH in first.note
    assert "benchmark" in first.note  # finding attributes are kept
    assert "references:" in first.note
    assert "https://cloud.google.com/storage/docs/access-control" in first.note
    # The payload satisfies the regular evidence API constraints.
    assert EvidenceCreate(**first.model_dump()).title == first.title
    assert len(first.note) <= 20_000

    _, second = mapped[1]
    assert second.title == "[high] Discord Webhook"
    assert "CVE-2026-12345" in second.note
    assert "CWE-798" in second.note
    assert "acme/demo-extension" in second.note
    assert "install.js:3" in second.note
    assert "https://attack.mitre.org/techniques/T1567/004/" in second.note
    assert "// demo package script" in second.note


def test_import_creates_evidence_and_reimport_skips_duplicates(client: TestClient) -> None:
    session = _create_session(client)
    response = _import(client, make_bundle())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["session_id"] == session["id"]
    assert body["source_tool"] == "PagerWesi"
    assert body["bundle_generated_at"] == "2026-12-24T00:00:00Z"
    assert body["findings_total"] == 2
    assert body["evidence_total"] == 2
    assert body["created"] == 2
    assert body["skipped"] == 0
    assert body["dry_run"] is False
    assert [item["action"] for item in body["items"]] == ["created", "created"]
    assert body["items"][0]["finding_id"] == CRITICAL_ID
    assert body["items"][0]["severity"] == "critical"
    assert body["items"][0]["artifact_ref"] == f"security-findings:{CRITICAL_ID}"

    stored = client.get(f"/sessions/{session['id']}", headers=AUTH).json()["evidence"]
    assert len(stored) == 2
    titles = [item["title"] for item in stored]
    assert titles == [
        "[critical] Cloud Storage bucket IAM is not public",
        "[high] Discord Webhook",
    ]
    assert stored[0]["artifact_ref"] == f"security-findings:{CRITICAL_ID}"
    assert "public_members=allUsers" in stored[0]["note"]
    assert "CVE-2026-12345" in stored[1]["note"]

    # Re-importing the same bundle is a no-op.
    again = _import(client, make_bundle())
    assert again.status_code == 200, again.text
    assert again.json()["created"] == 0
    assert again.json()["skipped"] == 2
    assert [item["action"] for item in again.json()["items"]] == ["skipped", "skipped"]
    assert len(client.get(f"/sessions/{session['id']}", headers=AUTH).json()["evidence"]) == 2


def test_imported_evidence_appears_in_both_reports(client: TestClient) -> None:
    session = _create_session(client)
    assert _import(client, make_bundle()).status_code == 200
    markdown = client.get(f"/sessions/{session['id']}/report.md", headers=AUTH).text
    assert "[critical] Cloud Storage bucket IAM is not public" in markdown
    assert "public_members=allUsers" in markdown
    assert f"security-findings:{CRITICAL_ID}" in markdown
    html = client.get(f"/sessions/{session['id']}/report.html", headers=AUTH).text
    assert "[critical] Cloud Storage bucket IAM is not public" in html
    assert "public_members=allUsers" in html
    assert "&lt;script&gt;" not in html


def test_dry_run_plans_without_writing(client: TestClient) -> None:
    session = _create_session(client)
    response = _import(client, make_bundle(), dry_run=True)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["dry_run"] is True
    assert body["created"] == 2
    assert body["skipped"] == 0
    assert [item["action"] for item in body["items"]] == ["created", "created"]
    assert client.get(f"/sessions/{session['id']}", headers=AUTH).json()["evidence"] == []


def test_existing_evidence_with_the_same_artifact_ref_is_skipped(client: TestClient) -> None:
    session = _create_session(client)
    existing = client.post(
        f"/sessions/{session['id']}/evidence",
        json={
            "title": "Preexisting finding",
            "note": "Imported earlier by hand.",
            "artifact_ref": f"security-findings:{CRITICAL_ID}",
        },
        headers=AUTH,
    )
    assert existing.status_code == 201
    response = _import(client, make_bundle())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["created"] == 1
    assert body["skipped"] == 1
    assert body["items"][0]["action"] == "skipped"
    assert body["items"][1]["action"] == "created"
    assert len(client.get(f"/sessions/{session['id']}", headers=AUTH).json()["evidence"]) == 2


def test_unknown_session_is_404(client: TestClient) -> None:
    response = client.post(
        "/sessions/999/evidence/import",
        json={"bundle": make_bundle()},
        headers=AUTH,
    )
    assert response.status_code == 404


def test_empty_bundle_is_an_allowed_noop(client: TestClient) -> None:
    session = _create_session(client)
    bundle = make_bundle()
    bundle["findings"] = []
    bundle["evidence"] = []
    bundle["summary"] = {
        "total": 0,
        "by_status": {
            "open": 0,
            "triaged": 0,
            "in_progress": 0,
            "resolved": 0,
            "accepted": 0,
            "false_positive": 0,
        },
        "by_severity": {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0},
    }
    response = _import(client, bundle)
    assert response.status_code == 200, response.text
    assert response.json()["created"] == 0
    assert response.json()["items"] == []
    assert client.get(f"/sessions/{session['id']}", headers=AUTH).json()["evidence"] == []


def _invalid_bundles() -> list[tuple[str, dict]]:
    cases: list[tuple[str, dict]] = []

    def case(name: str, mutate) -> None:
        bundle = make_bundle()
        mutate(bundle)
        cases.append((name, bundle))

    case("unsupported schema version", lambda b: b.update(schema_version="0.2"))
    case("unknown top-level field", lambda b: b.update(extra="nope"))
    case("unknown finding field", lambda b: b["findings"][0].update(extra="nope"))
    case("explicit null optional field", lambda b: b["findings"][0].update(description=None))
    case("bad severity", lambda b: b["findings"][0].update(severity="extreme"))
    case("bad status", lambda b: b["findings"][0].update(status="new"))
    case("bad category", lambda b: b["findings"][0].update(category="web"))
    case("naive timestamp", lambda b: b["findings"][0].update(created_at="2026-12-24T00:00:00"))
    case("bad timestamp", lambda b: b["findings"][0].update(created_at="yesterday"))
    case("bad asset type", lambda b: b["findings"][0].update(asset={"type": "Cloud", "id": "x"}))
    case("bad cve", lambda b: b["findings"][1]["identifiers"].update(cve=["2026-1234"]))
    case(
        "duplicate evidence reference",
        lambda b: b["findings"][0].update(evidence=[EVIDENCE_1, EVIDENCE_1]),
    )
    case("empty evidence reference", lambda b: b["findings"][0].update(evidence=[]))
    case("bad reference uri", lambda b: b["findings"][0].update(references=["not a uri"]))
    case("missing evidence record", lambda b: b["findings"][0].update(evidence=["ev:missing"]))
    case("orphan evidence record", lambda b: b["evidence"].append(_text_record("orphan")))
    case("duplicate finding id", lambda b: b["findings"][1].update(id=CRITICAL_ID))
    case("duplicate evidence id", lambda b: b["evidence"][1].update(id=EVIDENCE_1))
    case("summary total mismatch", lambda b: b["summary"].update(total=99))
    case(
        "summary status mismatch",
        lambda b: b["summary"]["by_status"].update(open=9),
    )
    case(
        "summary severity mismatch",
        lambda b: b["summary"]["by_severity"].update(critical=9),
    )
    case(
        "evidence finding_id does not match",
        lambda b: b["evidence"][0].update(finding_id=HIGH_ID),
    )
    case(
        "evidence finding_id unknown",
        lambda b: b["evidence"][0].update(finding_id="pagerwesi:missing:000000000000"),
    )
    case(
        "evidence referenced by two findings with finding_id set",
        lambda b: (
            b["findings"][1].update(evidence=[EVIDENCE_1]),
            b["evidence"][1].update(id=EVIDENCE_2),
        ),
    )
    case("wrong evidence hash", lambda b: b["evidence"][0].update(hash="sha256:not-hex"))
    case("negative size_bytes", lambda b: b["evidence"][0].update(size_bytes=-1))
    case("boolean size_bytes", lambda b: b["evidence"][0].update(size_bytes=True))
    case("boolean summary total", lambda b: b["summary"].update(total=True))
    case("boolean summary counter", lambda b: b["summary"]["by_status"].update(open=True))
    case("empty advisory entry", lambda b: b["findings"][0]["identifiers"].update(advisory=[""]))
    case("empty evidence summary", lambda b: b["evidence"][0].update(summary=""))
    return cases


@pytest.mark.parametrize(
    ("name", "bundle"),
    _invalid_bundles(),
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_invalid_bundles_are_422_and_write_nothing(
    client: TestClient, name: str, bundle: dict
) -> None:
    session = _create_session(client)
    response = _import(client, bundle)
    assert response.status_code == 422, f"{name}: {response.text}"
    detail = response.json()["detail"]
    text = detail if isinstance(detail, str) else " ".join(str(item) for item in detail)
    assert "security-findings" in text or "bundle" in text
    assert client.get(f"/sessions/{session['id']}", headers=AUTH).json()["evidence"] == []


def test_validate_bundle_error_is_specific() -> None:
    bundle = make_bundle()
    bundle["evidence"] = bundle["evidence"][:1]
    with pytest.raises(BundleValidationError) as excinfo:
        validate_bundle(bundle)
    message = str(excinfo.value)
    assert "is not in the bundle" in message or "not referenced" in message

    with pytest.raises(BundleValidationError, match="must be a JSON object"):
        validate_bundle(["not", "a", "bundle"])

    with pytest.raises(BundleValidationError, match="extra"):
        validate_bundle(make_bundle() | {"extra": 1})


def test_long_content_is_clipped_with_a_marker() -> None:
    bundle = make_bundle()
    long_content = "x" * 30_000
    bundle["evidence"][0]["content"] = long_content
    mapped = findings_to_evidence(validate_bundle(bundle))
    note = mapped[0][1].note
    assert len(note) <= 20_000
    assert "... [truncated]" in note
    assert "x" * 30_000 not in note


def test_long_title_and_artifact_ref_are_clipped() -> None:
    bundle = make_bundle()
    bundle["findings"][0]["title"] = "T" * 512
    bundle["findings"][0]["id"] = "pagerwesi:" + "a" * 240
    bundle["evidence"][0]["finding_id"] = bundle["findings"][0]["id"]
    bundle["findings"][0]["evidence"] = [EVIDENCE_1]
    mapped = findings_to_evidence(validate_bundle(bundle))
    payload = mapped[0][1]
    assert len(payload.title) <= 200
    assert payload.title.endswith("... [truncated]")
    assert len(payload.artifact_ref) <= 500


def test_too_many_findings_are_rejected(client: TestClient) -> None:
    bundle = make_bundle()
    template = bundle["findings"][0]
    template_evidence = bundle["evidence"][0]
    bundle["findings"] = []
    bundle["evidence"] = []
    for index in range(501):
        finding_id = f"example:finding-{index:04d}"
        evidence_id = f"ev:{index:04d}"
        finding = copy.deepcopy(template)
        finding["id"] = finding_id
        finding["evidence"] = [evidence_id]
        record = copy.deepcopy(template_evidence)
        record["id"] = evidence_id
        record["finding_id"] = finding_id
        bundle["findings"].append(finding)
        bundle["evidence"].append(record)
    bundle["summary"]["total"] = 501
    bundle["summary"]["by_status"] = {
        "open": 501,
        "triaged": 0,
        "in_progress": 0,
        "resolved": 0,
        "accepted": 0,
        "false_positive": 0,
    }
    bundle["summary"]["by_severity"] = {
        "info": 0,
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 501,
    }
    session = _create_session(client)
    response = _import(client, bundle)
    assert response.status_code == 422
    assert "500" in str(response.json()["detail"])
    assert client.get(f"/sessions/{session['id']}", headers=AUTH).json()["evidence"] == []


def test_oversized_bundle_request_is_rejected(client: TestClient) -> None:
    session = _create_session(client)
    bundle = make_bundle()
    bundle["evidence"][0]["content"] = "x" * (FINDINGS_IMPORT_MAX_CHARS + 100)
    response = _import(client, bundle)
    assert response.status_code == 422
    assert client.get(f"/sessions/{session['id']}", headers=AUTH).json()["evidence"] == []


def test_import_requires_analyst_but_reads_need_only_viewer(client: TestClient) -> None:
    for role in ("viewer", "analyst"):
        created = client.post(
            "/users",
            json={"username": role, "password": PASSWORD, "role": role},
            headers=AUTH,
        )
        assert created.status_code == 201, created.text
    session = _create_session(client)
    viewer = _login(client, "viewer")
    analyst = _login(client, "analyst")

    viewer_response = client.post(
        f"/sessions/{session['id']}/evidence/import",
        json={"bundle": make_bundle()},
        headers=viewer,
    )
    assert viewer_response.status_code == 403
    assert "analyst" in viewer_response.json()["detail"]

    allowed = client.post(
        f"/sessions/{session['id']}/evidence/import",
        json={"bundle": make_bundle()},
        headers=analyst,
    )
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["created"] == 2

    session_id = session["id"]
    read = client.get(f"/sessions/{session_id}", headers=viewer)
    assert read.status_code == 200
    assert len(read.json()["evidence"]) == 2


def test_bundle_import_schema_rejects_missing_bundle(client: TestClient) -> None:
    session = _create_session(client)
    response = client.post(
        f"/sessions/{session['id']}/evidence/import",
        json={},
        headers=AUTH,
    )
    assert response.status_code == 422
