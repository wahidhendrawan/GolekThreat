"""Import security-findings v0.1 bundles as GolekThreat hunt evidence.

Reference format: https://github.com/wahidhendrawan/security-findings (v0.1).
The shared schema is Draft 2020-12 with three closed top-level records
(``Finding``, ``Evidence`` and the ``Bundle`` envelope). GolekThreat validates
the bundle in Python against that contract (including the referential-integrity
and summary checks the JSON Schema cannot express) and maps every finding to
one evidence item on the target hunt session.

Mapping decisions:

* one finding becomes one ``evidence_items`` row; its linked evidence records
  are rendered into that row's note (summary, asset, reference, hash, size,
  metadata and clipped content);
* the evidence ``artifact_ref`` is ``security-findings:<finding id>`` so a
  re-import can skip findings already attached to the session;
* the row title is ``[<severity>] <finding title>`` and the note keeps the
  finding id, source tool/version, asset, identifiers, description, remediation,
  references and attributes;
* a note is capped at the API's 20,000-character limit. Long evidence content
  is clipped with an explicit marker and the full bundle remains the source of
  truth in security-findings.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Mapping
from datetime import datetime
from types import UnionType
from typing import Any, Literal, Union, get_args, get_origin
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

from .schemas import (
    FINDINGS_IMPORT_MAX_EVIDENCE,
    FINDINGS_IMPORT_MAX_FINDINGS,
    TEXT,
    EvidenceCreate,
)

SCHEMA_VERSION = "0.1"
STATUS_KEYS = ("open", "triaged", "in_progress", "resolved", "accepted", "false_positive")
SEVERITY_KEYS = ("info", "low", "medium", "high", "critical")
ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]*$"
MAX_ID_CHARS = 256
MAX_EVIDENCE_TITLE_CHARS = 200
MAX_ARTIFACT_REF_CHARS = 500
MAX_CONTENT_IN_NOTE = 4_000
MAX_BLOB_IN_NOTE = 1_500
TRUNCATION_MARKER = "... [truncated]"


class BundleValidationError(ValueError):
    """The supplied document is not a valid security-findings v0.1 bundle."""


def _validate_timestamp(value: str) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not text:
        raise ValueError("must be a non-empty RFC 3339 timestamp")
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        raise ValueError("must be an RFC 3339 timestamp with a UTC offset") from None
    if parsed.tzinfo is None:
        raise ValueError("must include a UTC offset")
    return text


def _validate_uri(value: str) -> str:
    parsed = urlsplit(value)
    if not parsed.scheme or any(char.isspace() for char in value):
        raise ValueError("must be an absolute URI")
    return value


class _StrictRecord(BaseModel):
    """Closed record: unknown fields and explicit nulls are rejected like the schema."""

    model_config = ConfigDict(extra="forbid")

    @field_validator("*", mode="before")
    @classmethod
    def _reject_boolean_integers(cls, value: Any, info: ValidationInfo) -> Any:
        # JSON Schema integers do not include booleans; Pydantic's lax int would accept them.
        field = cls.model_fields.get(info.field_name) if info.field_name else None
        if (
            field is not None
            and isinstance(value, bool)
            and _is_integer_annotation(field.annotation)
        ):
            raise ValueError("must be an integer, not a boolean")
        return value

    @model_validator(mode="after")
    def _reject_explicit_nulls(self):
        for name in self.model_fields_set:
            if getattr(self, name) is None:
                raise ValueError(f"{name} must not be null")
        return self


def _is_integer_annotation(annotation: Any) -> bool:
    if annotation is int:
        return True
    if get_origin(annotation) in (Union, UnionType):
        return int in get_args(annotation)
    return False


class FindingSource(_StrictRecord):
    tool: str = Field(min_length=1, max_length=128)
    version: str | None = Field(default=None, min_length=1, max_length=64)
    url: str | None = Field(default=None, min_length=1, max_length=2048)

    @field_validator("url")
    @classmethod
    def _url(cls, value: str | None) -> str | None:
        return None if value is None else _validate_uri(value)


class FindingAsset(_StrictRecord):
    type: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_]*$")
    id: str = Field(min_length=1, max_length=1024)
    name: str | None = Field(default=None, min_length=1, max_length=512)
    location: str | None = Field(default=None, min_length=1, max_length=1024)


class FindingIdentifiers(_StrictRecord):
    cve: list[str] | None = Field(default=None, max_length=10_000)
    cwe: list[str] | None = Field(default=None, max_length=10_000)
    ghsa: list[str] | None = Field(default=None, max_length=10_000)
    advisory: list[str] | None = Field(default=None, max_length=10_000)
    control_id: str | None = Field(default=None, min_length=1, max_length=128)
    rule_id: str | None = Field(default=None, min_length=1, max_length=256)
    signature_id: str | None = Field(default=None, min_length=1, max_length=256)
    alert_id: str | None = Field(default=None, min_length=1, max_length=256)
    package: str | None = Field(default=None, min_length=1, max_length=512)

    @field_validator("cve")
    @classmethod
    def _cve(cls, values: list[str] | None) -> list[str] | None:
        return _pattern_list(values, r"^CVE-[0-9]{4}-[0-9]{4,}$", "cve")

    @field_validator("cwe")
    @classmethod
    def _cwe(cls, values: list[str] | None) -> list[str] | None:
        return _pattern_list(values, r"^CWE-[0-9]+$", "cwe")

    @field_validator("ghsa")
    @classmethod
    def _ghsa(cls, values: list[str] | None) -> list[str] | None:
        return _pattern_list(values, r"^GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$", "ghsa")

    @field_validator("advisory")
    @classmethod
    def _advisory(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        for value in values:
            if not 1 <= len(value) <= 256:
                raise ValueError("advisory entries must be 1 to 256 characters")
        return values

    @model_validator(mode="after")
    def _unique_lists(self):
        for name in ("cve", "cwe", "ghsa", "advisory"):
            values = getattr(self, name)
            if values is not None and len(set(values)) != len(values):
                raise ValueError(f"{name} must not contain duplicates")
        return self


def _pattern_list(values: list[str] | None, pattern: str, label: str) -> list[str] | None:
    if values is None:
        return None
    compiled = re.compile(pattern)
    for value in values:
        if not isinstance(value, str) or not compiled.fullmatch(value):
            raise ValueError(f"{label} entries must match {pattern}")
    return values


class Finding(_StrictRecord):
    schema_version: Literal["0.1"]
    id: str = Field(min_length=1, max_length=MAX_ID_CHARS, pattern=ID_PATTERN)
    source: FindingSource
    title: str = Field(min_length=1, max_length=512)
    description: str | None = Field(default=None, min_length=1, max_length=8192)
    severity: Literal["info", "low", "medium", "high", "critical"]
    status: Literal["open", "triaged", "in_progress", "resolved", "accepted", "false_positive"]
    category: Literal[
        "audit",
        "configuration",
        "vulnerability",
        "malware",
        "secret",
        "supply_chain",
        "alert",
        "other",
    ]
    created_at: str
    updated_at: str | None = None
    asset: FindingAsset
    identifiers: FindingIdentifiers | None = None
    evidence: list[str] = Field(min_length=1, max_length=10_000)
    remediation: str | None = Field(default=None, min_length=1, max_length=8192)
    references: list[str] | None = Field(default=None, max_length=10_000)
    attributes: dict[str, Any] | None = None

    @field_validator("created_at")
    @classmethod
    def _created_at(cls, value: str) -> str:
        return _validate_timestamp(value)

    @field_validator("updated_at")
    @classmethod
    def _updated_at(cls, value: str | None) -> str | None:
        return None if value is None else _validate_timestamp(value)

    @field_validator("references")
    @classmethod
    def _references(cls, values: list[str] | None) -> list[str] | None:
        if values is None:
            return None
        for value in values:
            if len(value) > 2048:
                raise ValueError("references entries must be at most 2048 characters")
            _validate_uri(value)
        return values

    @model_validator(mode="after")
    def _unique_lists(self):
        if len(set(self.evidence)) != len(self.evidence):
            raise ValueError("evidence must not contain duplicate ids")
        if self.references is not None and len(set(self.references)) != len(self.references):
            raise ValueError("references must not contain duplicate URIs")
        return self


class EvidenceRecord(_StrictRecord):
    schema_version: Literal["0.1"]
    id: str = Field(min_length=1, max_length=MAX_ID_CHARS, pattern=ID_PATTERN)
    finding_id: str | None = Field(
        default=None, min_length=1, max_length=MAX_ID_CHARS, pattern=ID_PATTERN
    )
    kind: Literal[
        "snippet",
        "match",
        "log",
        "file",
        "config",
        "http_exchange",
        "screenshot",
        "artifact",
        "command_output",
        "scan_output",
        "reference",
        "other",
    ]
    source_tool: str = Field(min_length=1, max_length=128)
    collected_at: str
    summary: str = Field(min_length=1, max_length=2048)
    content: str | None = None
    asset: FindingAsset
    reference: str | None = Field(default=None, min_length=1, max_length=2048)
    hash: str | None = Field(default=None, pattern=r"^(sha256|sha512|sha1|md5):[0-9a-f]+$")
    size_bytes: int | None = Field(default=None, ge=0)
    metadata: dict[str, Any] | None = None

    @field_validator("collected_at")
    @classmethod
    def _collected_at(cls, value: str) -> str:
        return _validate_timestamp(value)


class StatusCounts(_StrictRecord):
    open: int = Field(ge=0)
    triaged: int = Field(ge=0)
    in_progress: int = Field(ge=0)
    resolved: int = Field(ge=0)
    accepted: int = Field(ge=0)
    false_positive: int = Field(ge=0)


class SeverityCounts(_StrictRecord):
    info: int = Field(ge=0)
    low: int = Field(ge=0)
    medium: int = Field(ge=0)
    high: int = Field(ge=0)
    critical: int = Field(ge=0)


class BundleSummary(_StrictRecord):
    total: int = Field(ge=0)
    by_status: StatusCounts
    by_severity: SeverityCounts


class SecurityFindingsBundle(_StrictRecord):
    schema_version: Literal["0.1"]
    generated_at: str
    source: FindingSource
    findings: list[Finding] = Field(max_length=FINDINGS_IMPORT_MAX_FINDINGS)
    evidence: list[EvidenceRecord] = Field(max_length=FINDINGS_IMPORT_MAX_EVIDENCE)
    summary: BundleSummary
    attributes: dict[str, Any] | None = None

    @field_validator("generated_at")
    @classmethod
    def _generated_at(cls, value: str) -> str:
        return _validate_timestamp(value)


def _cross_check(bundle: SecurityFindingsBundle) -> list[str]:
    """The referential and summary checks from security-findings scripts/validate.py."""
    errors: list[str] = []
    finding_ids = [finding.id for finding in bundle.findings]
    for value, count in sorted(Counter(finding_ids).items()):
        if count > 1:
            errors.append(f"findings: duplicate id {value!r}")

    evidence_ids = [record.id for record in bundle.evidence]
    for value, count in sorted(Counter(evidence_ids).items()):
        if count > 1:
            errors.append(f"evidence: duplicate id {value!r}")

    known_findings = set(finding_ids)
    known_evidence = set(evidence_ids)
    referenced_by: dict[str, list[str]] = {evidence_id: [] for evidence_id in evidence_ids}

    for finding in bundle.findings:
        for reference in finding.evidence:
            if reference not in known_evidence:
                errors.append(
                    f"finding {finding.id!r}: evidence {reference!r} is not in the bundle"
                )
            else:
                referenced_by[reference].append(finding.id)

    for record in bundle.evidence:
        finders = referenced_by.get(record.id, [])
        if not finders:
            errors.append(f"evidence {record.id!r}: not referenced by any finding")
        if record.finding_id is not None:
            if record.finding_id not in known_findings:
                errors.append(
                    f"evidence {record.id!r}: finding_id {record.finding_id!r} is not in the bundle"
                )
            elif record.finding_id not in finders:
                errors.append(
                    f"evidence {record.id!r}: finding_id {record.finding_id!r} does not "
                    "reference this evidence"
                )
            elif len(finders) > 1:
                errors.append(
                    f"evidence {record.id!r}: finding_id is set but "
                    f"{len(finders)} findings reference it"
                )

    actual_status = Counter(finding.status for finding in bundle.findings)
    actual_severity = Counter(finding.severity for finding in bundle.findings)
    if bundle.summary.total != len(bundle.findings):
        errors.append(
            f"summary.total is {bundle.summary.total} but the bundle has "
            f"{len(bundle.findings)} findings"
        )
    for key in STATUS_KEYS:
        claimed = getattr(bundle.summary.by_status, key)
        if claimed != actual_status.get(key, 0):
            errors.append(
                f"summary.by_status.{key} is {claimed} but "
                f"{actual_status.get(key, 0)} findings have that value"
            )
    for key in SEVERITY_KEYS:
        claimed = getattr(bundle.summary.by_severity, key)
        if claimed != actual_severity.get(key, 0):
            errors.append(
                f"summary.by_severity.{key} is {claimed} but "
                f"{actual_severity.get(key, 0)} findings have that value"
            )
    return errors


def _format_errors(exc: ValidationError) -> str:
    parts: list[str] = []
    for error in exc.errors()[:20]:
        location = ".".join(str(part) for part in error["loc"]) or "bundle"
        parts.append(f"{location}: {error['msg']}")
    return "; ".join(parts)


def validate_bundle(document: Any) -> SecurityFindingsBundle:
    """Validate a security-findings v0.1 bundle, or raise BundleValidationError."""
    if not isinstance(document, Mapping):
        raise BundleValidationError("bundle must be a JSON object")
    try:
        bundle = SecurityFindingsBundle.model_validate(document)
    except ValidationError as exc:
        raise BundleValidationError(_format_errors(exc)) from None
    errors = _cross_check(bundle)
    if errors:
        raise BundleValidationError("; ".join(errors[:20]))
    return bundle


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= len(TRUNCATION_MARKER):
        return text[:limit]
    return text[: limit - len(TRUNCATION_MARKER)].rstrip() + TRUNCATION_MARKER


def _compact(document: Any, limit: int) -> str:
    try:
        rendered = json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        rendered = str(document)
    return _clip(rendered, limit)


def _asset_line(asset: FindingAsset) -> str:
    details = [asset.type, asset.id]
    if asset.name:
        details.append(f"name={asset.name}")
    if asset.location:
        details.append(f"location={asset.location}")
    return " | ".join(details)


def _identifier_line(identifiers: FindingIdentifiers | None) -> str | None:
    if identifiers is None:
        return None
    parts: list[str] = []
    for name in (
        "cve",
        "cwe",
        "ghsa",
        "advisory",
        "control_id",
        "rule_id",
        "signature_id",
        "alert_id",
        "package",
    ):
        value = getattr(identifiers, name)
        if value is None:
            continue
        if isinstance(value, list):
            parts.append(f"{name}={', '.join(value)}")
        else:
            parts.append(f"{name}={value}")
    return "; ".join(parts) or None


def _evidence_block(record: EvidenceRecord, position: int) -> str:
    lines = [f"{position}. {record.id} [{record.kind}] {record.summary}"]
    lines.append(f"   source_tool: {record.source_tool} | collected_at: {record.collected_at}")
    lines.append(f"   asset: {_asset_line(record.asset)}")
    if record.reference:
        lines.append(f"   reference: {_clip(record.reference, 2048)}")
    details = []
    if record.hash:
        details.append(f"hash: {record.hash}")
    if record.size_bytes is not None:
        details.append(f"size_bytes: {record.size_bytes}")
    if details:
        lines.append(f"   {' | '.join(details)}")
    if record.metadata is not None:
        lines.append(f"   metadata: {_compact(record.metadata, MAX_BLOB_IN_NOTE)}")
    if record.content is not None:
        content = _clip(record.content, MAX_CONTENT_IN_NOTE)
        lines.append("   content:")
        lines.extend(f"   | {line}" for line in content.splitlines() or [""])
    return "\n".join(lines)


def finding_note(finding: Finding, evidence_by_id: Mapping[str, EvidenceRecord]) -> str:
    """Render one finding and its evidence records as an evidence note."""
    blocks: list[str] = [
        "security-findings v0.1 finding",
        f"id: {finding.id}",
        f"title: {finding.title}",
        f"source: {finding.source.tool}"
        + (f" {finding.source.version}" if finding.source.version else "")
        + (f" ({finding.source.url})" if finding.source.url else ""),
        f"severity: {finding.severity} | status: {finding.status} | category: {finding.category}",
        f"created_at: {finding.created_at}"
        + (f" | updated_at: {finding.updated_at}" if finding.updated_at else ""),
        f"asset: {_asset_line(finding.asset)}",
    ]
    identifiers = _identifier_line(finding.identifiers)
    if identifiers:
        blocks.append(f"identifiers: {identifiers}")
    if finding.description:
        blocks.append(f"description:\n{finding.description}")
    if finding.remediation:
        blocks.append(f"remediation:\n{finding.remediation}")
    if finding.references:
        blocks.append("references:\n" + "\n".join(f"- {ref}" for ref in finding.references))
    if finding.attributes is not None:
        blocks.append(f"attributes: {_compact(finding.attributes, MAX_BLOB_IN_NOTE)}")
    records = [evidence_by_id[reference] for reference in finding.evidence]
    blocks.append(f"evidence ({len(records)}):")
    blocks.extend(
        _evidence_block(record, position) for position, record in enumerate(records, start=1)
    )
    return _clip("\n".join(blocks), TEXT)


def finding_title(finding: Finding) -> str:
    return _clip(f"[{finding.severity}] {finding.title}", MAX_EVIDENCE_TITLE_CHARS)


def finding_artifact_ref(finding: Finding) -> str:
    return _clip(f"security-findings:{finding.id}", MAX_ARTIFACT_REF_CHARS)


def findings_to_evidence(
    bundle: SecurityFindingsBundle,
) -> list[tuple[Finding, EvidenceCreate]]:
    """Map every finding in a validated bundle to one evidence payload."""
    evidence_by_id = {record.id: record for record in bundle.evidence}
    mapped: list[tuple[Finding, EvidenceCreate]] = []
    for finding in bundle.findings:
        mapped.append(
            (
                finding,
                EvidenceCreate(
                    title=finding_title(finding),
                    note=finding_note(finding, evidence_by_id),
                    artifact_ref=finding_artifact_ref(finding),
                ),
            )
        )
    return mapped


def parse_bundle_import(
    document: Mapping[str, Any],
) -> tuple[SecurityFindingsBundle, list[tuple[Finding, EvidenceCreate]]]:
    """Validate a bundle and prepare all evidence rows before any database write."""
    bundle = validate_bundle(document)
    return bundle, findings_to_evidence(bundle)


def bundle_summary_counts(bundle: SecurityFindingsBundle) -> tuple[int, int]:
    return len(bundle.findings), len(bundle.evidence)
