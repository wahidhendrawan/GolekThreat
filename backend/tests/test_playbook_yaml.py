import copy
import re
from collections.abc import Generator

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from golekthreat.config import settings
from golekthreat.db import get_db
from golekthreat.main import app
from golekthreat.schemas import IMPORT_MAX_PLAYBOOKS, YAML_IMPORT_MAX_CHARS

AUTH = {"Authorization": f"Bearer {settings.golek_api_token}"}
PASSWORD = "correct-horse-battery"
PLAYBOOK = {
    "slug": "gt-yaml-test",
    "title": "YAML Test Playbook",
    "hypothesis": "A test hypothesis.",
    "severity": "high",
    "tactic": "Discovery",
    "technique": "System Information Discovery",
    "technique_id": "T1082",
    "data_sources": "Process telemetry",
    "expected_evidence": "Command line evidence.",
    "false_positives": "Administrative scripts.",
    "response": "Validate and document.",
    "steps": [
        {"title": "Review commands", "instruction": "Inspect process commands."},
        {"title": "Check hosts", "instruction": "Cross-check against inventory."},
    ],
    "queries": [{"platform": "KQL", "query": "DeviceProcessEvents | take 1"}],
}


@pytest.fixture()
def client(db: Session) -> Generator[TestClient, None, None]:
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app)
    app.dependency_overrides.clear()


def _create_playbook(client: TestClient, slug: str, **overrides) -> dict:
    response = client.post("/playbooks", json=PLAYBOOK | {"slug": slug} | overrides, headers=AUTH)
    assert response.status_code == 201, response.text
    return response.json()


def _import(client: TestClient, yaml_text: str, **options):
    return client.post("/playbooks/import", json={"yaml": yaml_text} | options, headers=AUTH)


def _export_playbook(client: TestClient, playbook_id: int) -> str:
    response = client.get(f"/playbooks/{playbook_id}/export.yaml", headers=AUTH)
    assert response.status_code == 200, response.text
    return response.text


def _bundle(*playbooks: dict) -> str:
    return yaml.safe_dump(
        {"version": 1, "playbooks": [copy.deepcopy(playbook) for playbook in playbooks]},
        sort_keys=False,
    )


def _login(client: TestClient, username: str) -> dict[str, str]:
    response = client.post("/auth/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def test_export_then_import_round_trip(client: TestClient) -> None:
    created = _create_playbook(client, "gt-yaml-roundtrip")
    exported = client.get(f"/playbooks/{created['id']}/export.yaml", headers=AUTH)

    assert exported.status_code == 200
    assert exported.headers["content-type"] == "application/yaml"
    assert (
        exported.headers["content-disposition"] == 'attachment; filename="gt-yaml-roundtrip.yaml"'
    )

    document = yaml.safe_load(exported.text)
    assert document["version"] == 1
    [exported_playbook] = document["playbooks"]
    assert "id" not in exported_playbook
    assert exported_playbook["slug"] == "gt-yaml-roundtrip"
    assert exported_playbook["steps"] == PLAYBOOK["steps"]
    assert exported_playbook["queries"] == PLAYBOOK["queries"]

    assert client.delete(f"/playbooks/{created['id']}", headers=AUTH).status_code == 204
    imported = _import(client, exported.text)
    assert imported.status_code == 200, imported.text
    assert imported.json() == {
        "created": 1,
        "updated": 0,
        "skipped": 0,
        "dry_run": False,
        "playbooks": [
            {"slug": "gt-yaml-roundtrip", "title": PLAYBOOK["title"], "action": "created"}
        ],
    }

    [restored] = client.get("/playbooks", headers=AUTH).json()
    assert isinstance(restored["id"], int)
    for field in (
        "slug",
        "title",
        "hypothesis",
        "severity",
        "tactic",
        "technique",
        "technique_id",
        "data_sources",
        "expected_evidence",
        "false_positives",
        "response",
    ):
        assert restored[field] == created[field]
    assert [(step["title"], step["instruction"]) for step in restored["steps"]] == [
        (step["title"], step["instruction"]) for step in PLAYBOOK["steps"]
    ]
    assert [(query["platform"], query["query"]) for query in restored["queries"]] == [
        (query["platform"], query["query"]) for query in PLAYBOOK["queries"]
    ]


def test_export_all_and_reimport_library(client: TestClient) -> None:
    first = _create_playbook(client, "gt-yaml-bravo", title="Bravo Hunt")
    second = _create_playbook(client, "gt-yaml-alpha", title="Alpha Hunt")
    exported = client.get("/playbooks/export.yaml", headers=AUTH)
    assert exported.status_code == 200
    assert exported.headers["content-type"] == "application/yaml"
    assert (
        exported.headers["content-disposition"]
        == 'attachment; filename="golekthreat-playbooks.yaml"'
    )
    document = yaml.safe_load(exported.text)
    assert [playbook["slug"] for playbook in document["playbooks"]] == [
        "gt-yaml-alpha",
        "gt-yaml-bravo",
    ]

    for playbook_id in (first["id"], second["id"]):
        assert client.delete(f"/playbooks/{playbook_id}", headers=AUTH).status_code == 204

    imported = _import(client, exported.text)
    assert imported.status_code == 200, imported.text
    assert imported.json()["created"] == 2
    assert sorted(
        playbook["slug"] for playbook in client.get("/playbooks", headers=AUTH).json()
    ) == [
        "gt-yaml-alpha",
        "gt-yaml-bravo",
    ]


def test_yaml_round_trip_preserves_unicode_and_multiline_text(client: TestClient) -> None:
    tricky = {
        "hypothesis": "Deteksi anomali — 日本語\nBaris kedua: 'kutipan' dan \"petik\".",
        "expected_evidence": "Line one\nLine two\n\nLine four",
        "response": "Escalate: tier-2 <security@example.invalid>?",
    }
    created = _create_playbook(client, "gt-yaml-unicode", **tricky)
    exported = _export_playbook(client, created["id"])
    assert client.delete(f"/playbooks/{created['id']}", headers=AUTH).status_code == 204

    assert _import(client, exported).status_code == 200
    [restored] = client.get("/playbooks", headers=AUTH).json()
    for field, value in tricky.items():
        assert restored[field] == value


def test_import_conflict_modes(client: TestClient) -> None:
    created = _create_playbook(client, "gt-yaml-conflict")
    document = yaml.safe_load(_export_playbook(client, created["id"]))
    document["playbooks"][0]["title"] = "Updated via YAML"
    document["playbooks"][0]["steps"] = [
        {"title": "Replacement step", "instruction": "Only this step remains."}
    ]
    updated_yaml = yaml.safe_dump(document, sort_keys=False)

    failed = _import(client, updated_yaml)
    assert failed.status_code == 409
    assert "already exists" in failed.json()["detail"]
    still_original = client.get(f"/playbooks/{created['id']}", headers=AUTH).json()
    assert still_original["title"] == PLAYBOOK["title"]
    assert len(still_original["steps"]) == 2

    skipped = _import(client, updated_yaml, on_conflict="skip")
    assert skipped.status_code == 200
    assert skipped.json()["created"] == 0
    assert skipped.json()["updated"] == 0
    assert skipped.json()["skipped"] == 1
    assert skipped.json()["playbooks"][0]["action"] == "skipped"
    assert (
        client.get(f"/playbooks/{created['id']}", headers=AUTH).json()["title"] == PLAYBOOK["title"]
    )

    updated = _import(client, updated_yaml, on_conflict="update")
    assert updated.status_code == 200
    assert updated.json()["created"] == 0
    assert updated.json()["updated"] == 1
    assert updated.json()["playbooks"][0]["action"] == "updated"
    [playbook] = client.get("/playbooks", headers=AUTH).json()
    assert playbook["id"] == created["id"]  # same row, updated in place
    assert playbook["title"] == "Updated via YAML"
    assert [step["title"] for step in playbook["steps"]] == ["Replacement step"]


def test_import_is_atomic_when_any_slug_conflicts(client: TestClient) -> None:
    _create_playbook(client, "gt-yaml-existing")
    document = _bundle(
        PLAYBOOK | {"slug": "gt-yaml-brand-new"},
        PLAYBOOK | {"slug": "gt-yaml-existing"},
    )

    response = _import(client, document)
    assert response.status_code == 409
    assert "gt-yaml-existing" in response.json()["detail"]
    assert [playbook["slug"] for playbook in client.get("/playbooks", headers=AUTH).json()] == [
        "gt-yaml-existing"
    ]


def test_import_dry_run_reports_actions_without_writing(client: TestClient) -> None:
    document = _bundle(PLAYBOOK | {"slug": "gt-yaml-dry"})
    preview = _import(client, document, dry_run=True)
    assert preview.status_code == 200
    assert preview.json() == {
        "created": 1,
        "updated": 0,
        "skipped": 0,
        "dry_run": True,
        "playbooks": [{"slug": "gt-yaml-dry", "title": PLAYBOOK["title"], "action": "created"}],
    }
    assert client.get("/playbooks", headers=AUTH).json() == []

    created = _create_playbook(client, "gt-yaml-dry-update")
    bundle = yaml.safe_load(_export_playbook(client, created["id"]))
    bundle["playbooks"][0]["title"] = "Not saved"
    preview = _import(client, yaml.safe_dump(bundle), on_conflict="update", dry_run=True)
    assert preview.status_code == 200
    assert preview.json()["updated"] == 1
    assert preview.json()["playbooks"][0]["action"] == "updated"
    assert (
        client.get(f"/playbooks/{created['id']}", headers=AUTH).json()["title"] == PLAYBOOK["title"]
    )


def test_import_accepts_single_playbook_and_plain_list(client: TestClient) -> None:
    single = _import(client, yaml.safe_dump(PLAYBOOK | {"slug": "gt-yaml-single"}))
    assert single.status_code == 200, single.text
    assert single.json()["created"] == 1

    rows = _import(
        client,
        yaml.safe_dump(
            [
                copy.deepcopy(PLAYBOOK) | {"slug": "gt-yaml-list-one"},
                copy.deepcopy(PLAYBOOK) | {"slug": "gt-yaml-list-two"},
            ]
        ),
    )
    assert rows.status_code == 200, rows.text
    assert rows.json()["created"] == 2
    assert sorted(
        playbook["slug"] for playbook in client.get("/playbooks", headers=AUTH).json()
    ) == [
        "gt-yaml-list-one",
        "gt-yaml-list-two",
        "gt-yaml-single",
    ]


@pytest.mark.parametrize(
    ("document", "fragment"),
    [
        ("playbooks: [unclosed", "Invalid YAML"),
        ("just a string", "Expected a playbook"),
        ({"playbooks": []}, "No playbooks found"),
        ({}, "Expected a playbook"),
        ({"version": 2, "playbooks": [PLAYBOOK]}, "Unsupported playbook export version 2"),
        ({"version": True, "playbooks": [PLAYBOOK]}, "version must be an integer"),
        ({"playbooks": "not-a-list"}, "must be a list"),
        (["just", "strings"], "must be a mapping"),
        ([PLAYBOOK | {"slug": ""}], "Invalid playbook data"),
        (
            [{k: v for k, v in (PLAYBOOK | {"slug": "gt-yaml-missing"}).items() if k != "title"}],
            "title",
        ),
        ([PLAYBOOK | {"slug": "gt-yaml-bad-severity", "severity": "extreme"}], "severity"),
        (
            [PLAYBOOK | {"slug": "gt-yaml-bad-steps", "steps": [{"title": "no instruction"}]}],
            "instruction",
        ),
    ],
)
def test_import_rejects_invalid_documents(client: TestClient, document, fragment: str) -> None:
    text = document if isinstance(document, str) else yaml.safe_dump(document)
    response = _import(client, text)
    assert response.status_code == 422, response.text
    detail = response.json()["detail"]
    assert isinstance(detail, str) and fragment in detail
    assert client.get("/playbooks", headers=AUTH).json() == []


def test_import_rejects_yaml_aliases_and_unsafe_tags(client: TestClient) -> None:
    aliased = "playbooks:\n  - &base\n    slug: gt-yaml-alias\n  - *base\n"
    response = _import(client, aliased)
    assert response.status_code == 422
    assert "aliases are not supported" in response.json()["detail"]

    unsafe = "playbooks:\n  - !!python/object/apply:os.system ['echo pwned']\n"
    response = _import(client, unsafe)
    assert response.status_code == 422
    assert "Invalid YAML" in response.json()["detail"]
    assert client.get("/playbooks", headers=AUTH).json() == []


def test_import_limits_and_duplicate_slugs(client: TestClient) -> None:
    too_big = _import(client, "x" * (YAML_IMPORT_MAX_CHARS + 1))
    assert too_big.status_code == 422

    too_many = _import(
        client,
        yaml.safe_dump(
            [
                copy.deepcopy(PLAYBOOK) | {"slug": f"gt-yaml-batch-{index}"}
                for index in range(IMPORT_MAX_PLAYBOOKS + 1)
            ]
        ),
    )
    assert too_many.status_code == 422
    assert "Too many playbooks" in too_many.json()["detail"]

    duplicate = _bundle(
        PLAYBOOK | {"slug": "gt-yaml-same"},
        PLAYBOOK | {"slug": "gt-yaml-same"},
    )
    response = _import(client, duplicate)
    assert response.status_code == 422
    assert "Duplicate playbook slug" in response.json()["detail"]
    assert client.get("/playbooks", headers=AUTH).json() == []


def test_export_filename_is_sanitized(client: TestClient) -> None:
    created = _create_playbook(client, "gt/../weird slug")
    response = client.get(f"/playbooks/{created['id']}/export.yaml", headers=AUTH)
    assert response.status_code == 200
    assert response.headers["content-disposition"] == 'attachment; filename="gt-weird-slug.yaml"'
    filename = response.headers["content-disposition"].split('filename="')[1].rstrip('"')
    assert re.fullmatch(r"[A-Za-z0-9_-]+\.yaml", filename)


def test_export_unknown_playbook_is_404(client: TestClient) -> None:
    assert client.get("/playbooks/999/export.yaml", headers=AUTH).status_code == 404


def test_import_and_export_permissions(client: TestClient) -> None:
    for role in ("viewer", "analyst"):
        created = client.post(
            "/users",
            json={"username": role, "password": PASSWORD, "role": role},
            headers=AUTH,
        )
        assert created.status_code == 201, created.text
    viewer = _login(client, "viewer")
    analyst = _login(client, "analyst")

    playbook = _create_playbook(client, "gt-yaml-rbac")
    assert client.get("/playbooks/export.yaml", headers=viewer).status_code == 200
    assert client.get(f"/playbooks/{playbook['id']}/export.yaml", headers=viewer).status_code == 200

    document = _bundle(PLAYBOOK | {"slug": "gt-yaml-rbac-import"})
    forbidden = client.post("/playbooks/import", json={"yaml": document}, headers=viewer)
    assert forbidden.status_code == 403
    assert "analyst" in forbidden.json()["detail"]
    assert client.get("/playbooks", headers=viewer).json()[0]["slug"] == "gt-yaml-rbac"

    allowed = client.post("/playbooks/import", json={"yaml": document}, headers=analyst)
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["created"] == 1
