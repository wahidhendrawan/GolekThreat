# Architecture

GolekThreat is a containerized web application for threat hunt playbook and
session management.

## Services

- `frontend`: React/Vite application served by Nginx.
- `api`: FastAPI application exposing REST endpoints. It optionally runs an
  in-process scheduler thread for due hunt schedules and can call one
  allowlisted Elasticsearch endpoint.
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

Outbound traffic is limited to the optional Elasticsearch adapter
(`GOLEK_ELASTIC_URL`, which must match `GOLEK_ELASTIC_ALLOWED_HOSTS`). Schedules
never take a target URL from a request, redirects are refused, and queries are
bounded by timeout, query count/length, result size and response size. See
[integrations.md](integrations.md).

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
```

Sessions copy playbook steps at creation time so analysts can update session
progress without mutating the original playbook. A scheduled run creates its
session the same way, executes the playbook's `Elastic`/`Elasticsearch` queries
through the adapter, stores matching documents as evidence and records the
outcome on the run. Query execution is all-or-nothing for evidence: a failed
query fails the run without writing partial results.

## Scheduling and the Optional Worker

- `POST /schedules` stores a cron expression (`cron.cron`), fixed-offset
  timezone, run parameters and the next UTC run time. The parser is pure Python
  and dependency-free; offset timezones avoid depending on a system tz database
  in the slim API image.
- Each tick selects enabled schedules whose `next_run_at` is due, advances
  `next_run_at` before executing (so an overlapping tick cannot duplicate a
  slot) and runs at most 20 schedules. The in-process worker is opt-in
  (`GOLEK_SCHEDULER_ENABLED`); external cron can call `POST /schedules/tick`.
  An in-process lock reports `busy: true` instead of overlapping ticks.
- The worker assumes one API process. Multiple replicas should disable it and
  use one external cron calling `/schedules/tick`; ticks are not coordinated in
  the database.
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

## MITRE ATT&CK Data

The UI includes a generated Enterprise ATT&CK technique catalog in
`frontend/src/mitreCatalog.ts`. It is generated from official MITRE ATT&CK STIX
data and checked into the repo so builds do not need network access.

## Current Boundaries

- The in-process scheduler is a single-process worker; there is no distributed
  queue or cross-replica locking. Use an external tick if you run several API
  replicas.
- One Elasticsearch connection (API key auth, `query_string` queries) is
  configured per API instance; there is no per-schedule cluster routing.
- No migrations framework yet; SQLAlchemy creates tables at startup for the MVP.
  New tables appear automatically; changes to existing columns still need a
  manual migration.
- Reports are generated as Markdown and standalone HTML over HTTP; playbooks can be
  exchanged as YAML through `/playbooks/export.yaml` and `/playbooks/import`.
