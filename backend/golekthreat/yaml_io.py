"""Playbook YAML interchange: export the library and parse/validate imports.

The exported document is a versioned envelope so the format can evolve:

    version: 1
    playbooks:
      - slug: ...

Imports accept that envelope, a single playbook mapping, or a plain list of
playbooks. Only safe YAML types are loaded, and anchors/aliases are rejected so a
small document cannot expand into a huge object graph.
"""

from __future__ import annotations

import re
from typing import Any

import yaml
from fastapi import HTTPException
from pydantic import ValidationError
from yaml.events import AliasEvent

from .models import Playbook
from .schemas import IMPORT_MAX_PLAYBOOKS, PlaybookCreate

FORMAT_VERSION = 1
YAML_MEDIA_TYPE = "application/yaml"


class _NoAliasSafeLoader(yaml.SafeLoader):
    """SafeLoader that refuses YAML anchors/aliases (only plain data is expected)."""

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        if self.check_event(AliasEvent):
            event = self.peek_event()
            raise yaml.constructor.ConstructorError(
                None, None, "YAML aliases are not supported", event.start_mark
            )
        return super().compose_node(parent, index)


def _load_yaml(text: str) -> Any:
    try:
        return yaml.load(text, Loader=_NoAliasSafeLoader)
    except yaml.YAMLError as exc:
        problem = getattr(exc, "problem", None) or "invalid YAML"
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise HTTPException(status_code=422, detail=f"Invalid YAML: {problem}{where}") from None


def _playbook_entries(document: Any) -> list[dict[str, Any]]:
    if isinstance(document, dict):
        if "playbooks" in document:
            version = document.get("version", FORMAT_VERSION)
            if isinstance(version, bool) or not isinstance(version, int):
                raise HTTPException(
                    status_code=422, detail="The export version must be an integer."
                )
            if version != FORMAT_VERSION:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"Unsupported playbook export version {version}; "
                        f"this server reads version {FORMAT_VERSION}."
                    ),
                )
            items = document["playbooks"]
            if not isinstance(items, list):
                raise HTTPException(status_code=422, detail="The playbooks field must be a list.")
        elif "slug" in document:
            items = [document]
        else:
            raise HTTPException(
                status_code=422,
                detail=(
                    "Expected a playbook, a list of playbooks, or a document with a playbooks list."
                ),
            )
    elif isinstance(document, list):
        items = document
    else:
        raise HTTPException(
            status_code=422,
            detail="Expected a playbook, a list of playbooks, or a document with a playbooks list.",
        )

    if not items:
        raise HTTPException(status_code=422, detail="No playbooks found to import.")
    if len(items) > IMPORT_MAX_PLAYBOOKS:
        raise HTTPException(
            status_code=422,
            detail=f"Too many playbooks in one import (limit {IMPORT_MAX_PLAYBOOKS}).",
        )
    if not all(isinstance(item, dict) for item in items):
        raise HTTPException(
            status_code=422, detail="Every playbook in the import must be a mapping."
        )
    return items


def _validate_entries(entries: list[dict[str, Any]]) -> list[PlaybookCreate]:
    playbooks: list[PlaybookCreate] = []
    errors: list[str] = []
    for index, entry in enumerate(entries, start=1):
        slug = entry.get("slug")
        label = f"playbook {index}"
        if isinstance(slug, str) and slug:
            label += f" ({slug})"
        try:
            playbooks.append(PlaybookCreate.model_validate(entry))
        except ValidationError as exc:
            details = "; ".join(
                f"{'.'.join(str(part) for part in error['loc']) or 'value'}: {error['msg']}"
                for error in exc.errors()
            )
            errors.append(f"{label}: {details}")
    if errors:
        raise HTTPException(status_code=422, detail="Invalid playbook data: " + " | ".join(errors))
    return playbooks


def parse_playbooks_yaml(text: str) -> list[PlaybookCreate]:
    """Parse and fully validate a YAML import before any database write."""
    return _validate_entries(_playbook_entries(_load_yaml(text)))


def _playbook_document(playbook: Playbook) -> dict[str, Any]:
    return {
        "slug": playbook.slug,
        "title": playbook.title,
        "hypothesis": playbook.hypothesis,
        "severity": playbook.severity.value,
        "tactic": playbook.tactic,
        "technique": playbook.technique,
        "technique_id": playbook.technique_id,
        "data_sources": playbook.data_sources,
        "expected_evidence": playbook.expected_evidence,
        "false_positives": playbook.false_positives,
        "response": playbook.response,
        "steps": [
            {"title": step.title, "instruction": step.instruction}
            for step in sorted(playbook.steps, key=lambda item: item.position)
        ],
        "queries": [
            {"platform": query.platform, "query": query.query} for query in playbook.queries
        ],
    }


def render_playbooks_yaml(playbooks: list[Playbook]) -> str:
    """Render playbooks as the versioned YAML export envelope."""
    document = {
        "version": FORMAT_VERSION,
        "playbooks": [_playbook_document(playbook) for playbook in playbooks],
    }
    body = yaml.safe_dump(document, sort_keys=False, allow_unicode=True, default_flow_style=False)
    return (
        "# GolekThreat playbook export. Import with POST /playbooks/import.\n"
        f"# Format version: {FORMAT_VERSION}\n"
        f"{body}"
    )


def export_filename(slug: str) -> str:
    """ASCII download filename derived from a slug, safe for a Content-Disposition header."""
    safe = re.sub(r"[^A-Za-z0-9_-]+", "-", slug).strip("-_") or "playbook"
    return f"{safe[:80]}.yaml"
