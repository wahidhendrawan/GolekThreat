# Architecture

GolekThreat is a containerized web application for threat hunt playbook and
session management.

## Services

- `frontend`: React/Vite application served by Nginx.
- `api`: FastAPI application exposing REST endpoints. It optionally runs an
  in-process scheduler thread for due hunt schedules and can call one
  allowlisted Elasticsearch endpoint and one allowlisted Splunk endpoint.
- `postgres`: PostgreSQL 19 database.

## Request Flow

```text
Browser
  -> http://localhost:3000
  -> Nginx frontend
  -> /api/* proxy
  -> FastAPI api:8000
  -> PostgreSQL
```

The frontend defaults to `VITE_API_URL=/api`. In Docker Compose, Nginx proxies
`/api/*` to the `api` service over the Compose network. This avoids browser-side
CORS and host-name issues when the app is opened from a LAN IP.

Outbound traffic is limited to the optional Elasticsearch and Splunk adapters
(`GOLEK_ELASTIC_URL` / `GOLEK_SPLUNK_URL`, which must match their `_ALLOWED_HOSTS`
entries). Schedules never take a target URL from a request, redirects and
environment proxies are refused, and queries are bounded by timeout, query
count/length, result size and response size. See [integrations.md](integrations.md).

Only the frontend is published on the host. The API and PostgreSQL are reachable
only on the Compose network, and every API route except `/health` requires
`Authorization: Bearer <GOLEK_API_TOKEN>`.

## Domain Model

```text
Playbook
  -> PlaybookStep[]
  -> PlaybookQuery[]
  -> HuntSession[]
  -> HuntSchedule[]

HuntSession
  -> SessionStep[]
  -> EvidenceItem[]

HuntSchedule
  -> HuntRun[]        (manual or scheduled; completed or failed)
  -> HuntSession      (one session per run, kept if the schedule is deleted)

CaseHandoff
  -> HuntSession      (one session per case_key; kept as a trail if the session is deleted)

SchedulerLease
  -> one row coordinating /schedules/tick across API replicas
```

Sessions copy playbook steps at creation time so analysts can update session
progress without mutating the original playbook. A scheduled run creates its
session the same way, executes the playbook's `Elastic`/`Elasticsearch` and
`Splunk`/`SPL` queries through the configured adapters, stores matching
documents as evidence and records the outcome on the run. Query execution is
all-or-nothing for evidence: a failed query fails the run without writing
partial results.

## Scheduling and the Optional Worker

- `POST /schedules` stores a cron expression (`cron.cron`), fixed-offset
  timezone, run parameters and the next UTC run time. The parser is pure Python
  and dependency-free; offset timezones avoid depending on a system tz database
  in the slim API image.
- Each tick selects enabled schedules whose `next_run_at` is due, advances
  `next_run_at` with a conditional update before executing (so an overlapping
  tick or replica cannot duplicate a slot) and runs at most 20 schedules. The
  in-process worker is opt-in (`GOLEK_SCHEDULER_ENABLED`); external cron can
  call `POST /schedules/tick`.
- Ticks coordinate across API replicas through a short-lived `scheduler_leases`
  row plus the per-schedule conditional claim. An in-process lock and the
  database lease report `busy: true` instead of overlapping ticks; a crashed
  replica's lease expires after `GOLEK_SCHEDULER_LEASE_SECONDS`. The claim is
  the final guard if a lease expires during a long tick.
- Run history lives in `hunt_runs`; sessions are the analyst-facing work item.
  The scheduler creates no new tables lazily: `create_all` creates
  `hunt_schedules` and `hunt_runs` at startup, including on existing databases
  that already have the original tables.

## Cross-Tool Evidence Import

`POST /sessions/{id}/evidence/import` validates a `security-findings` v0.1
bundle in Python (closed Pydantic models plus the referential and summary
checks from that format's validator) and maps each finding to one evidence
item. Findings already attached to the session (same
`security-findings:<finding id>` artifact reference) are skipped. The reference
repository is read-only for GolekThreat; only the v0.1 contract is consumed.

## ThreatDock Case Handoff

`POST /integrations/threatdock/handoffs` receives ThreatDock's
`threatdock.case.handoff` webhook. It validates the case envelope and the
embedded `security-findings` v0.1 bundle, stores the case by unique `case_key`
(idempotent), creates a hunt session from the dedicated
`threatdock-case-handoff` playbook and imports each finding as evidence. The
receiver has its own bearer-token dependency: the optional
`GOLEK_THREATDOCK_HANDOFF_TOKEN` is analyst-scoped and accepted only on that
route, while the shared token and analyst/admin user tokens keep working. The
stored envelope is the audit trail even if the session is later deleted.

## MITRE ATT&CK Data

The UI includes a generated Enterprise ATT&CK technique catalog in
`frontend/src/mitreCatalog.ts`. It is generated from official MITRE ATT&CK STIX
data and checked into the repo so builds do not need network access.

## Current Boundaries

- Scheduler coordination is database-based (lease + conditional slot claim), not
  a distributed job queue: a lease only makes one tick run at a time, and the
  in-process worker still executes runs synchronously. A crashed run is not
  replayed; the next slot is computed from the current time.
- One Elasticsearch connection (API key auth, `query_string` queries) and one
  Splunk management connection (bearer-token auth, one-shot SPL) are configured
  per API instance; there is no per-schedule cluster routing. Unconfigured
  Splunk queries remain manual; unconfigured Elasticsearch queries fail.
- The ThreatDock receiver is one-way: triage decisions in GolekThreat are not
  synced back to ThreatDock, and handoff payloads are authenticated by bearer
  token rather than per-payload signatures.
- No migrations framework yet; SQLAlchemy creates tables at startup for the MVP.
  New tables appear automatically; changes to existing columns still need a
  manual migration.
- Reports are generated as Markdown and standalone HTML over HTTP; playbooks can be
  exchanged as YAML through `/playbooks/export.yaml` and `/playbooks/import`.
