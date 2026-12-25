import json
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .cron import MAX_CRON_LENGTH, CronError, normalize_timezone, parse_cron
from .elastic import INDEX_PATTERN
from .models import Role, RunStatus, RunTrigger, SessionStatus, Severity, StepStatus

TEXT = 20_000  # notes, instructions and similar free text
QUERY = 50_000
YAML_IMPORT_MAX_CHARS = 1_000_000  # one import request body
IMPORT_MAX_PLAYBOOKS = 100  # playbooks per import request
FINDINGS_IMPORT_MAX_CHARS = 2_000_000  # one security-findings bundle request body
FINDINGS_IMPORT_MAX_FINDINGS = 500
FINDINGS_IMPORT_MAX_EVIDENCE = 2_000


class LoginRequest(BaseModel):
    username: str = Field(max_length=80)
    password: str = Field(max_length=256)


class LoginResponse(BaseModel):
    token: str
    username: str
    role: Role


class MeRead(BaseModel):
    username: str
    role: Role


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9._-]+$")
    password: str = Field(min_length=12, max_length=256)
    role: Role = Role.viewer


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    role: Role
    created_at: datetime


class PlaybookStepRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    position: int
    title: str
    instruction: str


class PlaybookQueryRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    platform: str
    query: str


class PlaybookStepCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    instruction: str = Field(min_length=1, max_length=TEXT)


class PlaybookQueryCreate(BaseModel):
    platform: str = Field(min_length=1, max_length=60)
    query: str = Field(min_length=1, max_length=QUERY)


class PlaybookCreate(BaseModel):
    slug: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=200)
    hypothesis: str = Field(min_length=1, max_length=TEXT)
    severity: Severity = Severity.medium
    tactic: str = Field(min_length=1, max_length=120)
    technique: str = Field(min_length=1, max_length=160)
    technique_id: str = Field(min_length=1, max_length=40)
    data_sources: str = Field(min_length=1, max_length=TEXT)
    expected_evidence: str = Field(min_length=1, max_length=TEXT)
    false_positives: str = Field(min_length=1, max_length=TEXT)
    response: str = Field(min_length=1, max_length=TEXT)
    steps: list[PlaybookStepCreate] = Field(max_length=200)
    queries: list[PlaybookQueryCreate] = Field(default=[], max_length=200)


class PlaybookUpdate(PlaybookCreate):
    pass


class PlaybookRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    slug: str
    title: str
    hypothesis: str
    severity: Severity
    tactic: str
    technique: str
    technique_id: str
    data_sources: str
    expected_evidence: str
    false_positives: str
    response: str
    created_at: datetime
    steps: list[PlaybookStepRead]
    queries: list[PlaybookQueryRead]


class PlaybookImportRequest(BaseModel):
    """YAML document exported with GET /playbooks/export.yaml or written by hand."""

    yaml: str = Field(min_length=1, max_length=YAML_IMPORT_MAX_CHARS)
    on_conflict: Literal["fail", "skip", "update"] = "fail"
    dry_run: bool = False


class ImportedPlaybook(BaseModel):
    slug: str
    title: str
    action: Literal["created", "updated", "skipped"]


class PlaybookImportResult(BaseModel):
    created: int
    updated: int
    skipped: int
    dry_run: bool
    playbooks: list[ImportedPlaybook]


class HuntSessionCreate(BaseModel):
    playbook_id: int
    analyst: str = Field(default="Unassigned", max_length=120)
    scope: str = Field(default="Not defined", max_length=TEXT)


class HuntSessionUpdate(BaseModel):
    title: str = Field(min_length=1, max_length=220)
    analyst: str = Field(max_length=120)
    scope: str = Field(max_length=TEXT)
    status: SessionStatus


class SessionStepUpdate(BaseModel):
    status: StepStatus
    notes: str = Field(default="", max_length=TEXT)


class SessionStepRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    position: int
    title: str
    instruction: str
    status: StepStatus
    notes: str


class EvidenceCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    note: str = Field(min_length=1, max_length=TEXT)
    artifact_ref: str = Field(default="", max_length=500)


class EvidenceUpdate(EvidenceCreate):
    pass


class EvidenceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    note: str
    artifact_ref: str
    created_at: datetime


class HuntSessionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    analyst: str
    scope: str
    status: SessionStatus
    started_at: datetime
    playbook: PlaybookRead
    steps: list[SessionStepRead]
    evidence: list[EvidenceRead]


class CoverageItem(BaseModel):
    tactic: str
    technique_id: str
    technique: str
    playbook_count: int


def _validate_schedule_cron(value: str) -> str:
    try:
        parse_cron(value)
    except CronError as exc:
        raise ValueError(str(exc)) from None
    return value.strip()


def _validate_schedule_timezone(value: str) -> str:
    try:
        return normalize_timezone(value)
    except CronError as exc:
        raise ValueError(str(exc)) from None


def _validate_index_pattern(value: str | None) -> str | None:
    if value is None:
        return None
    pattern = value.strip()
    if not pattern or not INDEX_PATTERN.fullmatch(pattern) or ".." in pattern:
        raise ValueError("index_pattern may contain only letters, digits, '_', '.', '*' and '-'")
    return pattern


class HuntScheduleCreate(BaseModel):
    playbook_id: int = Field(ge=1)
    name: str = Field(min_length=1, max_length=200)
    cron: str = Field(min_length=1, max_length=MAX_CRON_LENGTH)
    timezone: str = Field(default="UTC", max_length=16)
    analyst: str = Field(default="Scheduled Hunt", max_length=120)
    scope: str = Field(default="Not defined", max_length=TEXT)
    index_pattern: str | None = Field(default=None, max_length=255)
    lookback_hours: int = Field(default=24, ge=1, le=720)
    max_results: int = Field(default=100, ge=1, le=1000)
    enabled: bool = True

    @field_validator("cron")
    @classmethod
    def _cron(cls, value: str) -> str:
        return _validate_schedule_cron(value)

    @field_validator("timezone")
    @classmethod
    def _timezone(cls, value: str) -> str:
        return _validate_schedule_timezone(value)

    @field_validator("index_pattern")
    @classmethod
    def _index_pattern(cls, value: str | None) -> str | None:
        return _validate_index_pattern(value)


class HuntScheduleUpdate(HuntScheduleCreate):
    pass


class HuntScheduleRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    playbook_id: int
    name: str
    cron: str
    timezone: str
    analyst: str
    scope: str
    index_pattern: str | None
    lookback_hours: int
    max_results: int
    enabled: bool
    next_run_at: datetime | None
    last_run_at: datetime | None
    created_at: datetime
    playbook: PlaybookRead


class HuntRunRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    schedule_id: int
    session_id: int | None
    trigger: RunTrigger
    status: RunStatus
    started_at: datetime
    finished_at: datetime | None
    queries_executed: int
    matched_total: int
    evidence_created: int
    message: str
    error: str


class HuntTickResult(BaseModel):
    now: datetime
    busy: bool = False
    ran: int
    runs: list[HuntRunRead]


class ElasticIntegrationRead(BaseModel):
    configured: bool
    endpoint: str | None
    allowed_hosts: list[str]
    default_index: str
    timestamp_field: str
    timeout_seconds: float
    max_results: int
    max_queries_per_run: int
    max_query_chars: int
    max_response_bytes: int
    scheduler_enabled: bool
    scheduler_interval_seconds: int
    error: str | None = None


class SplunkIntegrationRead(BaseModel):
    configured: bool
    endpoint: str | None
    allowed_hosts: list[str]
    timeout_seconds: float
    max_results: int
    max_queries_per_run: int
    max_query_chars: int
    max_response_bytes: int
    error: str | None = None


class ThreatDockHandoffRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    case_key: str
    source: str
    title: str
    destination: str
    severity: str | None
    playbook_id: int | None
    session_id: int | None
    findings_total: int
    evidence_created: int
    evidence_skipped: int
    received_by: str
    received_at: datetime


class ThreatDockHandoffResult(ThreatDockHandoffRead):
    status: Literal["created", "duplicate"]


class ThreatDockHandoffDetail(ThreatDockHandoffRead):
    payload: dict[str, Any]


class SecurityFindingsImportRequest(BaseModel):
    """A security-findings v0.1 bundle to import as evidence on a session."""

    bundle: dict[str, Any]
    dry_run: bool = False

    @field_validator("bundle")
    @classmethod
    def _bundle_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise ValueError("bundle must be a JSON object") from exc
        if len(encoded) > FINDINGS_IMPORT_MAX_CHARS:
            raise ValueError(f"bundle is larger than {FINDINGS_IMPORT_MAX_CHARS} characters")
        return value


class ImportedFindingRead(BaseModel):
    finding_id: str
    title: str
    severity: str
    artifact_ref: str
    action: Literal["created", "skipped"]


class SecurityFindingsImportResult(BaseModel):
    session_id: int
    source_tool: str
    bundle_generated_at: str
    findings_total: int
    evidence_total: int
    created: int
    skipped: int
    dry_run: bool
    items: list[ImportedFindingRead]
