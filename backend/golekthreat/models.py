from datetime import UTC, datetime
from enum import Enum

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy import Enum as SqlEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class StepStatus(str, Enum):
    pending = "pending"
    running = "running"
    evidence_found = "evidence_found"
    false_positive = "false_positive"
    no_finding = "no_finding"


class SessionStatus(str, Enum):
    running = "running"
    completed = "completed"
    archived = "archived"


class Role(str, Enum):
    viewer = "viewer"  # read everything
    analyst = "analyst"  # run hunts: create and edit playbooks, sessions, steps, evidence
    admin = "admin"  # also delete playbooks and manage users


class RunTrigger(str, Enum):
    manual = "manual"
    scheduled = "scheduled"


class RunStatus(str, Enum):
    running = "running"
    completed = "completed"
    failed = "failed"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(200))
    role: Mapped[Role] = mapped_column(SqlEnum(Role), default=Role.viewer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )

    tokens: Mapped[list["UserToken"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class UserToken(Base):
    __tablename__ = "user_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )

    user: Mapped[User] = relationship(back_populates="tokens")


class Playbook(Base):
    __tablename__ = "playbooks"

    id: Mapped[int] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(200))
    hypothesis: Mapped[str] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(SqlEnum(Severity), default=Severity.medium)
    tactic: Mapped[str] = mapped_column(String(120))
    technique: Mapped[str] = mapped_column(String(160))
    technique_id: Mapped[str] = mapped_column(String(40))
    data_sources: Mapped[str] = mapped_column(Text)
    expected_evidence: Mapped[str] = mapped_column(Text)
    false_positives: Mapped[str] = mapped_column(Text)
    response: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )

    steps: Mapped[list["PlaybookStep"]] = relationship(
        back_populates="playbook", cascade="all, delete-orphan", order_by="PlaybookStep.position"
    )
    queries: Mapped[list["PlaybookQuery"]] = relationship(
        back_populates="playbook", cascade="all, delete-orphan"
    )
    sessions: Mapped[list["HuntSession"]] = relationship(back_populates="playbook")
    schedules: Mapped[list["HuntSchedule"]] = relationship(back_populates="playbook")


class PlaybookStep(Base):
    __tablename__ = "playbook_steps"

    id: Mapped[int] = mapped_column(primary_key=True)
    playbook_id: Mapped[int] = mapped_column(
        ForeignKey("playbooks.id", ondelete="CASCADE"), index=True
    )
    position: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(200))
    instruction: Mapped[str] = mapped_column(Text)

    playbook: Mapped[Playbook] = relationship(back_populates="steps")


class PlaybookQuery(Base):
    __tablename__ = "playbook_queries"

    id: Mapped[int] = mapped_column(primary_key=True)
    playbook_id: Mapped[int] = mapped_column(
        ForeignKey("playbooks.id", ondelete="CASCADE"), index=True
    )
    platform: Mapped[str] = mapped_column(String(60))
    query: Mapped[str] = mapped_column(Text)

    playbook: Mapped[Playbook] = relationship(back_populates="queries")


class HuntSession(Base):
    __tablename__ = "hunt_sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    playbook_id: Mapped[int] = mapped_column(ForeignKey("playbooks.id"), index=True)
    title: Mapped[str] = mapped_column(String(220))
    analyst: Mapped[str] = mapped_column(String(120), default="Unassigned")
    scope: Mapped[str] = mapped_column(Text, default="Not defined")
    status: Mapped[SessionStatus] = mapped_column(
        SqlEnum(SessionStatus), default=SessionStatus.running
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )

    playbook: Mapped[Playbook] = relationship(back_populates="sessions")
    steps: Mapped[list["SessionStep"]] = relationship(
        back_populates="session", cascade="all, delete-orphan", order_by="SessionStep.position"
    )
    evidence: Mapped[list["EvidenceItem"]] = relationship(
        back_populates="session", cascade="all, delete-orphan"
    )


class SessionStep(Base):
    __tablename__ = "session_steps"

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("hunt_sessions.id", ondelete="CASCADE"), index=True
    )
    position: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(200))
    instruction: Mapped[str] = mapped_column(Text)
    status: Mapped[StepStatus] = mapped_column(SqlEnum(StepStatus), default=StepStatus.pending)
    notes: Mapped[str] = mapped_column(Text, default="")

    session: Mapped[HuntSession] = relationship(back_populates="steps")


class EvidenceItem(Base):
    __tablename__ = "evidence_items"

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("hunt_sessions.id", ondelete="CASCADE"), index=True
    )
    title: Mapped[str] = mapped_column(String(200))
    artifact_ref: Mapped[str] = mapped_column(String(500), default="")
    note: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )

    session: Mapped[HuntSession] = relationship(back_populates="evidence")


class HuntSchedule(Base):
    """A recurring hunt: a playbook plus when and how to run its queries."""

    __tablename__ = "hunt_schedules"

    id: Mapped[int] = mapped_column(primary_key=True)
    playbook_id: Mapped[int] = mapped_column(ForeignKey("playbooks.id"), index=True)
    name: Mapped[str] = mapped_column(String(200))
    cron: Mapped[str] = mapped_column(String(120))
    timezone: Mapped[str] = mapped_column(String(16), default="UTC")
    analyst: Mapped[str] = mapped_column(String(120), default="Scheduled Hunt")
    scope: Mapped[str] = mapped_column(Text, default="Not defined")
    # None means "use GOLEK_ELASTIC_INDEX"; a schedule may narrow it to its own pattern.
    index_pattern: Mapped[str | None] = mapped_column(String(255), nullable=True)
    lookback_hours: Mapped[int] = mapped_column(Integer, default=24)
    max_results: Mapped[int] = mapped_column(Integer, default=100)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )

    playbook: Mapped[Playbook] = relationship(back_populates="schedules")
    runs: Mapped[list["HuntRun"]] = relationship(
        back_populates="schedule",
        cascade="all, delete-orphan",
        order_by="HuntRun.started_at.desc()",
    )


class HuntRun(Base):
    """One execution of a schedule, kept as run history next to its hunt session."""

    __tablename__ = "hunt_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    schedule_id: Mapped[int] = mapped_column(
        ForeignKey("hunt_schedules.id", ondelete="CASCADE"), index=True
    )
    # Sessions can be deleted on their own; the run record survives with a null link.
    session_id: Mapped[int | None] = mapped_column(
        ForeignKey("hunt_sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    trigger: Mapped[RunTrigger] = mapped_column(SqlEnum(RunTrigger), default=RunTrigger.manual)
    status: Mapped[RunStatus] = mapped_column(SqlEnum(RunStatus), default=RunStatus.running)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    queries_executed: Mapped[int] = mapped_column(Integer, default=0)
    matched_total: Mapped[int] = mapped_column(Integer, default=0)
    evidence_created: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[str] = mapped_column(Text, default="")
    error: Mapped[str] = mapped_column(Text, default="")

    schedule: Mapped[HuntSchedule] = relationship(back_populates="runs")
    session: Mapped[HuntSession | None] = relationship()


class CaseHandoff(Base):
    """An inbound ThreatDock case handoff and the hunt session it produced.

    ``case_key`` is unique so a re-delivered webhook is idempotent: the stored case
    trail is returned instead of creating a second session. The original envelope
    is kept as JSON for audit, even if the linked session is later deleted.
    """

    __tablename__ = "case_handoffs"

    id: Mapped[int] = mapped_column(primary_key=True)
    case_key: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    event: Mapped[str] = mapped_column(String(80), default="threatdock.case.handoff")
    source: Mapped[str] = mapped_column(String(80), default="ThreatDock")
    title: Mapped[str] = mapped_column(String(220))
    destination: Mapped[str] = mapped_column(String(80), default="golekthreat")
    severity: Mapped[str | None] = mapped_column(String(20), nullable=True)
    playbook_id: Mapped[int | None] = mapped_column(
        ForeignKey("playbooks.id", ondelete="SET NULL"), nullable=True
    )
    session_id: Mapped[int | None] = mapped_column(
        ForeignKey("hunt_sessions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    findings_total: Mapped[int] = mapped_column(Integer, default=0)
    evidence_created: Mapped[int] = mapped_column(Integer, default=0)
    evidence_skipped: Mapped[int] = mapped_column(Integer, default=0)
    payload: Mapped[str] = mapped_column(Text)
    payload_sha256: Mapped[str] = mapped_column(String(64))
    received_by: Mapped[str] = mapped_column(String(120))
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )


class SchedulerLease(Base):
    """Short-lived database lease coordinating ``/schedules/tick`` across replicas.

    Only the owner may release or renew a lease. If the owning process crashes the
    row expires and another replica can take over; the per-schedule claim in
    ``scheduling.tick_schedules`` is the second guard against duplicate runs.
    """

    __tablename__ = "scheduler_leases"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    owner: Mapped[str] = mapped_column(String(120))
    acquired_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
