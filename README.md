# GolekThreat 🔍

[![CI](https://github.com/wahidhendrawan/GolekThreat/actions/workflows/ci.yml/badge.svg)](https://github.com/wahidhendrawan/GolekThreat/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/wahidhendrawan/GolekThreat?sort=semver)](https://github.com/wahidhendrawan/GolekThreat/releases/latest)
[![License](https://img.shields.io/github/license/wahidhendrawan/GolekThreat)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/wahidhendrawan/GolekThreat/badge)](https://scorecard.dev/viewer/?uri=github.com/wahidhendrawan/GolekThreat)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/docker-compose%20ready-2496ED?logo=docker&logoColor=white)](docker-compose.yml)
[![React](https://img.shields.io/badge/frontend-React%2018-61DAFB?logo=react)](frontend/)
[![FastAPI](https://img.shields.io/badge/backend-FastAPI-009688?logo=fastapi)](backend/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-red)](docs/)
[![Pages](https://img.shields.io/badge/docs-🌐-orange.svg)](https://wahidhendrawan.github.io/GolekThreat/)
[![Last Commit](https://img.shields.io/github/last-commit/wahidhendrawan/GolekThreat)](https://github.com/wahidhendrawan/GolekThreat/commits/main)
[![GitHub stars](https://img.shields.io/github/stars/wahidhendrawan/GolekThreat?style=social)](https://github.com/wahidhendrawan/GolekThreat/stargazers)

GolekThreat is a threat hunting management console for building hunt playbooks,
mapping them to MITRE ATT&CK, running repeatable hunt sessions, tracking evidence,
and producing analyst-ready Markdown reports.

The name combines **Golek** (Javanese/Indonesian for "search") with threat hunting.

---

## ✨ Features

| Category | Features |
|---|---|
| **🎯 Playbook Engine** | Build structured hunt playbooks with hypothesis, severity, data sources, expected evidence, and response guidance |
| **📋 Step Management** | Ordered investigation steps with starter queries (Sigma, KQL, SPL, EQL, Wazuh) |
| **🔍 Hunt Sessions** | Execute playbooks as task-like work items with status, analyst, scope, and progress tracking |
| **📝 Evidence Tracking** | Record findings, artifacts, and analyst judgement per session step |
| **🗺️ MITRE ATT&CK** | Generated catalog from official STIX data — map playbooks to techniques and track coverage |
| **📊 ATT&CK Navigator Export** | Export coverage to MITRE ATT&CK Navigator JSON for visual gap analysis |
| **📥 YAML Interchange** | Export one playbook or the whole library as versioned YAML; import with validation, dry-run preview, and skip/update conflict handling |
| **⏰ Scheduled Hunts** | Run any playbook on a five-field cron schedule, trigger runs on demand, and keep run history with matched/evidence counters — in-process worker or external tick, coordinated across API replicas with a database lease |
| **🔌 SIEM Adapters** | Execute `Elastic`/`Elasticsearch` queries against an allowlisted cluster and `Splunk`/`SPL` searches against an allowlisted Splunk management endpoint, each with timeout, result-size and SSRF limits; matching documents become evidence |
| **🤝 ThreatDock Handoff** | Receive `threatdock.case.handoff` webhooks, validate the case envelope and `security-findings` v0.1 bundle, and idempotently create a hunt session plus evidence by `case_key` |
| **📥 Security Findings Import** | Import `security-findings` v0.1 bundles (PagerWesi, KalaScan) as session evidence with full bundle validation, dry-run preview and idempotent re-import |
| **📄 Report Generation** | Markdown reports and standalone, print-ready HTML reports (save as PDF) for analyst handoff |
| **🐳 Docker Ready** | Full stack: React + FastAPI + Nginx + PostgreSQL 19 — one `docker compose up` |

---

## What It Does

- Manage threat hunting playbooks with hypothesis, severity, data sources, expected evidence, false positives, response guidance, steps, and starter queries.
- Map playbooks to MITRE ATT&CK Enterprise techniques using a generated catalog from official ATT&CK STIX data.
- Run hunt sessions as task-like work items with status, analyst, scope, progress, step notes, and evidence logs.
- Add, edit, and delete evidence tied to hunt sessions.
- Track ATT&CK coverage across the playbook library.
- Export playbooks (one or the whole library) as YAML and import them with validation, a dry-run preview, and skip/update conflict handling.
- Schedule playbooks on cron, run them manually or from a worker/external tick, and follow each run through its session, evidence and history.
- Execute Elasticsearch queries from playbooks with a hard endpoint allowlist, no redirects, and timeout/size limits; matching documents are stored as evidence.
- Execute Splunk searches with the same allowlist, no-redirect, read-only SPL and timeout/size boundaries; rows become evidence.
- Receive ThreatDock case handoffs as validated, idempotent hunt sessions with imported findings evidence.
- Import shared `security-findings` v0.1 bundles (PagerWesi, KalaScan) into a session as evidence, with validation, dry-run and duplicate skipping.
- Generate Markdown and standalone HTML reports (print-ready for PDF) for analyst handoff.
- **Export ATT&CK Navigator JSON** for visual gap analysis and coverage review.
- Run as a Docker Compose stack with React, FastAPI, Nginx, and PostgreSQL.

## 📸 Screenshots

| Screen | Description |
|--------|-------------|
| **Playbook Management** | Create, edit, delete, and map hunt playbooks with ATT&CK techniques |
| **Hunt Tasks** | Start hunts from playbooks and manage running/completed/archived sessions |
| **Evidence Log** | Record findings, artifacts, and analyst judgement with severity scoring |
| **ATT&CK Coverage** | Visual coverage map of techniques covered by the hunt library |

---

## Architecture

```text
Browser
  -> frontend: React + Vite served by unprivileged Nginx (host port 3000)
  -> /api proxy: Nginx forwards API requests
  -> api: FastAPI + SQLAlchemy (internal port 8000, bearer token required)
  -> postgres: PostgreSQL 19 (internal only)

api -> Elasticsearch (optional, allowlisted host only; outbound query adapter)
api -> Splunk (optional, allowlisted host only; outbound search adapter)
ThreatDock -> api (optional inbound case handoff webhook, bearer token required)
```

See [docs/architecture.md](docs/architecture.md) for more detail.
Integration and scheduling details are in [docs/integrations.md](docs/integrations.md).

## Quick Start

```bash
cp .env.example .env
# Set GOLEK_API_TOKEN and POSTGRES_PASSWORD in .env, e.g. with openssl rand -hex 32
docker compose up --build
```

Open:

- Web UI: http://localhost:3000 (sign in with the admin account from `GOLEK_ADMIN_PASSWORD`)
- API health through frontend proxy: http://localhost:3000/api/health

The API seeds sample playbooks automatically when the database is empty.

## Configuration

Environment variables are documented in [.env.example](.env.example).

- `GOLEK_API_TOKEN` (required, at least 16 characters): shared bearer token for
  scripts and integrations; it acts as an admin. The API refuses to start without it.
- `GOLEK_ADMIN_USERNAME` (default `admin`) and `GOLEK_ADMIN_PASSWORD` (at least 12
  characters): the first web UI account, created once when the users table is empty.
  Admins create further accounts with `POST /users`.
- `POSTGRES_PASSWORD` (required): database password. Compose builds the API's
  `DATABASE_URL` from `POSTGRES_USER`, `POSTGRES_PASSWORD` and `POSTGRES_DB`, so use
  URL-safe characters. PostgreSQL only applies it when the volume is first created;
  for an existing volume, keep the old password or change it with `ALTER USER`.
- `FRONTEND_PORT` (default `3000`): the only published host port. The API and
  PostgreSQL are reachable only on the Compose network.
- `GOLEK_SCHEDULER_ENABLED` (Compose default `true`) and
  `GOLEK_SCHEDULER_INTERVAL_SECONDS` (default `60`): the in-process scheduler
  that runs due hunt schedules. Set it to `false` when an external cron calls
  `POST /schedules/tick`. `GOLEK_SCHEDULER_LEASE_SECONDS` (default `300`)
  bounds the database lease that serialises ticks across replicas.
- `GOLEK_ELASTIC_URL`, `GOLEK_ELASTIC_ALLOWED_HOSTS`, `GOLEK_ELASTIC_API_KEY`
  and the related `GOLEK_ELASTIC_*` limits: optional Elasticsearch adapter.
  The URL must match an exact allowed `host`/`host:port`; the API key is never
  returned. The adapter is off while `GOLEK_ELASTIC_URL` is empty. All limits
  and examples are documented in [docs/integrations.md](docs/integrations.md).
- `GOLEK_SPLUNK_URL`, `GOLEK_SPLUNK_ALLOWED_HOSTS`, `GOLEK_SPLUNK_TOKEN` and the
  related `GOLEK_SPLUNK_*` limits: optional Splunk adapter. A read-only token is
  sent as a bearer token and never returned. Splunk/SPL queries remain manual
  work while `GOLEK_SPLUNK_URL` is empty.
- `GOLEK_THREATDOCK_HANDOFF_TOKEN` (optional, at least 16 characters): dedicated
  analyst-scoped bearer token accepted only by the ThreatDock handoff receiver.
  The shared `GOLEK_API_TOKEN` or an analyst/admin user token also works.

The frontend uses a same-origin `/api` proxy in Docker so it works from
`localhost`, LAN IPs, and remote browser sessions without rebuilding for each host.

## Development

Backend:

```bash
cd backend
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
export GOLEK_API_TOKEN="$(openssl rand -hex 32)"
uvicorn golekthreat.main:app --reload
```

Docker and CI install the hash-pinned `backend/requirements.txt` /
`backend/requirements-dev.txt`, generated from `pyproject.toml` by `pip-compile`
on Python 3.12 (the exact command is in each file's header).

Frontend:

```bash
cd frontend
npm install
npm run dev
```

Tests and build checks:

```bash
cd backend
pytest

cd ../frontend
npm run build
```

## 📡 API Overview

Every route except `/health` and `/auth/login` requires `Authorization: Bearer <token>`,
where the token is either the shared `GOLEK_API_TOKEN` (acts as an admin) or a user token
from `POST /auth/login`. Requests without a valid token get `401`; a valid token with too
small a role gets `403`. Through the Docker stack, prefix paths with `/api`.

Roles: **viewer** reads everything; **analyst** also runs hunts (creates and edits
playbooks, sessions, steps and evidence, deletes sessions and evidence); **admin** also
deletes playbooks and manages users. Passwords are scrypt-hashed, tokens are stored hashed,
expire after 30 days, and are revoked by `POST /auth/logout` or by deleting the user. Ten
failed logins lock a username for 15 minutes (`429` with `Retry-After`).

```bash
curl -H "Authorization: Bearer $GOLEK_API_TOKEN" http://localhost:3000/api/playbooks
TOKEN=$(curl -s -X POST http://localhost:3000/api/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"'"$GOLEK_ADMIN_PASSWORD"'"}' | jq -r .token)
```

| Method | Endpoint | Role | Description |
|---|---|---|---|
| GET | `/health` | none | API health check |
| POST | `/auth/login` | none | Username + password to a bearer token |
| POST | `/auth/logout` | viewer | Revoke the current token |
| GET | `/auth/me` | viewer | Current username and role |
| GET | `/users` | admin | List users |
| POST | `/users` | admin | Create user (username, password, role) |
| DELETE | `/users/{id}` | admin | Delete user and its tokens |
| GET | `/playbooks` | viewer | List all playbooks |
| GET | `/playbooks/export.yaml` | viewer | Export all playbooks as YAML |
| POST | `/playbooks` | analyst | Create playbook |
| GET | `/playbooks/{id}` | viewer | Get playbook + steps + queries |
| PUT | `/playbooks/{id}` | analyst | Update playbook |
| DELETE | `/playbooks/{id}` | admin | Delete playbook |
| GET | `/playbooks/{id}/export.yaml` | viewer | Export one playbook as YAML |
| POST | `/playbooks/import` | analyst | Import YAML playbooks (dry run, conflict modes) |
| GET | `/sessions` | viewer | List hunt sessions |
| POST | `/sessions` | analyst | Start hunt session from playbook |
| GET | `/sessions/{id}` | viewer | Get session with steps and evidence |
| PATCH | `/sessions/{id}` | analyst | Update session title/analyst/scope/status |
| DELETE | `/sessions/{id}` | analyst | Delete session |
| PATCH | `/session-steps/{id}` | analyst | Update step status and notes |
| POST | `/sessions/{id}/evidence` | analyst | Add evidence item |
| POST | `/sessions/{id}/evidence/import` | analyst | Import a `security-findings` v0.1 bundle as evidence (dry run, idempotent) |
| PATCH | `/evidence/{id}` | analyst | Update evidence |
| DELETE | `/evidence/{id}` | analyst | Delete evidence |
| GET | `/schedules` | viewer | List hunt schedules |
| POST | `/schedules` | analyst | Create a cron schedule for a playbook |
| POST | `/schedules/tick` | analyst | Run every due schedule once (external cron entry point; DB-lease coordinated across replicas) |
| GET | `/schedules/{id}` | viewer | Get a schedule with its playbook |
| PATCH | `/schedules/{id}` | analyst | Update a schedule (full payload; changing cron/timezone/enabled recomputes `next_run_at`) |
| DELETE | `/schedules/{id}` | analyst | Delete a schedule and its run history (sessions stay) |
| POST | `/schedules/{id}/run` | analyst | Run a schedule now; returns the run record (completed or failed) |
| GET | `/schedules/{id}/runs` | viewer | Run history for a schedule |
| GET | `/runs/{id}` | viewer | Get one run record |
| GET | `/integrations/elasticsearch` | viewer | Elasticsearch endpoint, allowlist and limits (never the API key) |
| GET | `/integrations/splunk` | viewer | Splunk endpoint, allowlist and limits (never the token) |
| POST | `/integrations/threatdock/handoffs` | analyst or handoff token | Receive a `threatdock.case.handoff` webhook; idempotent by `case_key`, creates a session + evidence |
| GET | `/integrations/threatdock/handoffs` | viewer | List received ThreatDock cases, newest first |
| GET | `/integrations/threatdock/handoffs/{case_key}` | viewer | Get one received case with its stored envelope |
| GET | `/coverage` | viewer | ATT&CK coverage stats |
| GET | `/sessions/{id}/report.md` | viewer | Markdown report |
| GET | `/sessions/{id}/report.html` | viewer | Standalone HTML report |

## Import rules from Detection-Rules

`scripts/sync_detection_rules.py` turns the Sigma rules of
[Detection-Rules](https://github.com/wahidhendrawan/Detection-Rules) into playbooks, one per
rule, with the Sigma detection block as the hunt query:

```bash
python scripts/sync_detection_rules.py --push http://localhost:3000/api --token "$GOLEK_API_TOKEN"
```

Slugs are `dr-<rule id>`, so re-running skips rules that already exist (`409`).

## Playbook YAML Interchange

Playbooks can be exported as a versioned YAML document and imported back, which makes
it easy to keep a playbook library in Git, review hunts as code, or move playbooks
between environments.

```bash
# Export the whole library or a single playbook
curl -H "Authorization: Bearer $GOLEK_API_TOKEN" http://localhost:3000/api/playbooks/export.yaml -o playbooks.yaml
curl -H "Authorization: Bearer $GOLEK_API_TOKEN" http://localhost:3000/api/playbooks/1/export.yaml -o my-playbook.yaml

# Validate without writing (dry run)
curl -X POST http://localhost:3000/api/playbooks/import \
  -H "Authorization: Bearer $GOLEK_API_TOKEN" -H 'Content-Type: application/json' \
  -d "$(jq -Rs '{yaml: ., dry_run: true}' my-playbook.yaml)"

# Import, skipping playbooks whose slug already exists
curl -X POST http://localhost:3000/api/playbooks/import \
  -H "Authorization: Bearer $GOLEK_API_TOKEN" -H 'Content-Type: application/json' \
  -d "$(jq -Rs '{yaml: ., on_conflict: "skip"}' playbooks.yaml)"
```

The exported format (`version: 1`) is an envelope with a `playbooks` list; each item has
the same fields as `POST /playbooks`: slug, title, hypothesis, severity, ATT&CK mapping,
data sources, expected evidence, false positives, response, steps and queries. Imports
also accept a single playbook or a plain YAML list.

- Slug is the identity. `on_conflict` is `fail` (default: HTTP 409 and nothing is written),
  `skip`, or `update` (replaces the existing playbook and its steps/queries).
- Every playbook is validated before the transaction runs; a duplicate slug, invalid
  field, or conflicting batch leaves the database untouched.
- `dry_run: true` returns the planned actions (`created`, `updated`, `skipped`) and writes
  nothing.
- Imports are limited to 100 playbooks and 1,000,000 characters per request. YAML is
  loaded with the safe loader; custom tags and anchors/aliases are rejected.

## Scheduled Hunts, Elasticsearch and Splunk

A hunt schedule runs a playbook on a cron cadence and turns the playbook's
`Elastic`/`Elasticsearch` and `Splunk`/`SPL` queries into evidence from
allowlisted SIEM endpoints. Each run creates a normal hunt session plus a run
record in history, so automated hunts use the same steps, evidence, reports and
ATT&CK mapping as manual hunts. The web UI has a **Scheduled hunts** panel for
creating, pausing, running and inspecting schedules and their run history.

```bash
TOKEN="$GOLEK_API_TOKEN"

# Schedule the seeded admin-share playbook (its query platform is "Elastic")
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://localhost:3000/api/schedules \
  -d '{"playbook_id":3,"name":"Hourly admin share hunt","cron":"0 * * * *",
       "timezone":"UTC","analyst":"Scheduled Analyst","scope":"Windows servers",
       "index_pattern":"logs-*","lookback_hours":24,"max_results":50}'

# Run it now, or let the worker/tick run it when due
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
  http://localhost:3000/api/schedules/1/run
curl -fsS -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/schedules/1/runs
```

- **Cron:** five fields (`minute hour day-of-month month day-of-week`), lists,
  ranges, steps, month/weekday names and `@hourly`/`@daily`/`@weekly`/`@monthly`/
  `@yearly` aliases. Timezones are `UTC` or a fixed offset such as `+07:00`
  (WIB); IANA names are not accepted, so schedules mean the same thing in every
  container.
- **Worker vs external cron:** the API's in-process worker is enabled in Compose
  (`GOLEK_SCHEDULER_ENABLED=true`, default 60s interval). External cron can call
  `POST /schedules/tick` instead. Ticks are safe across API replicas: a database
  lease makes overlapping ticks return `busy: true` (default TTL
  `GOLEK_SCHEDULER_LEASE_SECONDS=300`), and each due slot is claimed with a
  conditional `next_run_at` update before it runs. You can keep the worker on
  every replica or disable it and use one external cron.
- **Run outcomes:** a run is `completed` or `failed` with `matched_total`,
  `evidence_created`, `message` and `error`. If any query fails, no partial
  evidence is written and the session stays `running` for the analyst. A
  playbook without runnable queries still creates a session and completes for
  manual execution.
- **Elasticsearch safety:** the endpoint comes only from `GOLEK_ELASTIC_URL` and
  must match `GOLEK_ELASTIC_ALLOWED_HOSTS` exactly. Redirects and environment
  proxies are refused; the index pattern is allowlisted; queries are sent in a
  POST body and bounded by timeout, query length/count, result size and
  response size. `GOLEK_ELASTIC_API_KEY` is never returned by the API.
- **Splunk safety:** the endpoint comes only from `GOLEK_SPLUNK_URL` and must
  match `GOLEK_SPLUNK_ALLOWED_HOSTS` exactly. Redirects and environment proxies
  are refused; one-shot SPL searches are sent as form data with a read-only
  command denylist and bounded by timeout, query length/count, result count,
  response size and lease/claim coordination. `GOLEK_SPLUNK_TOKEN` is sent as a
  bearer token and never returned. Splunk/SPL queries remain manual work while
  `GOLEK_SPLUNK_URL` is empty.
- **Evidence:** each matching document becomes an evidence item titled
  `Elasticsearch: <index>/<_id>` with artifact `elasticsearch://<index>/<_id>`
  (or `Splunk: <index>/<event id>` with artifact `splunk://<index>/<event id>`)
  and the query, lookback, total and JSON source excerpt in its note. Identical
  documents matched by two queries are stored once.

The complete reference — cron syntax, all environment variables, safety
boundaries, evidence mapping and limitations — is in
[docs/integrations.md](docs/integrations.md).

## Receiving ThreatDock Case Handoffs

ThreatDock can deliver a triaged alert case to `POST /integrations/threatdock/handoffs`
using its `threatdock.case.handoff` webhook. GolekThreat validates the case
envelope and embedded `security-findings` v0.1 bundle, stores the case by unique
`case_key` (so retries are idempotent) and creates a hunt session plus evidence
for every finding.

```bash
curl -fsS -X POST -H "Authorization: Bearer $GOLEK_THREATDOCK_HANDOFF_TOKEN" \
  -H 'Content-Type: application/json' --data @handoff.json \
  http://localhost:3000/api/integrations/threatdock/handoffs

curl -fsS -H "Authorization: Bearer $GOLEK_API_TOKEN" \
  http://localhost:3000/api/integrations/threatdock/handoffs
```

- The first delivery returns `201` with `status: "created"`; a redelivery with
  the same `case_key` returns `200` with `status: "duplicate"` and the original
  session. The stored envelope remains in the case trail even if the session is
  later deleted.
- Configure `GOLEK_THREATDOCK_HANDOFF_TOKEN` (at least 16 characters) on
  GolekThreat and the same value as ThreatDock's `GOLEKTHREAT_HANDOFF_TOKEN`; the
  shared `GOLEK_API_TOKEN` or an analyst/admin user token also works. Viewer
  tokens are refused.
- The receiver reuses the same strict v0.1 bundle validation and evidence
  mapping as `POST /sessions/{id}/evidence/import`, and auto-creates the
  `threatdock-case-handoff` triage playbook once.

The envelope, validation, idempotency and limitations are documented in
[docs/integrations.md](docs/integrations.md).

## Importing security-findings Bundles

`POST /sessions/{id}/evidence/import` ingests a
[`security-findings`](https://github.com/wahidhendrawan/security-findings) v0.1
bundle as evidence on one hunt session. This is the cross-tool bridge for
PagerWesi and KalaScan output.

```bash
# Preview, then import
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://localhost:3000/api/sessions/7/evidence/import \
  -d "$(jq -c '{bundle: ., dry_run: true}' bundle-pagerwesi.json)"
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://localhost:3000/api/sessions/7/evidence/import \
  -d "$(jq -c '{bundle: .}' bundle-pagerwesi.json)"
```

- Each finding becomes one evidence item: `[<severity>] <title>`, artifact
  `security-findings:<finding id>`, and a note with the finding details and all
  linked evidence records (content clipped to fit the 20,000-character note).
- Bundles are validated against the v0.1 contract (closed records, enums,
  patterns, RFC 3339 timestamps, unique IDs, referenced/orphan evidence,
  `finding_id` consistency and summary counters) before anything is written.
  Invalid bundles return `422` and write nothing.
- Re-importing a bundle skips findings already on the session; `dry_run` shows
  the plan. Limits: 500 findings, 2,000 evidence records, 2,000,000 characters
  per request. An empty bundle is a valid no-op.
- In the web UI, the evidence form has an **Import findings bundle** button that
  reads a bundle JSON file and imports it into the selected session.

## Reports

`GET /sessions/{id}/report.md` returns the Markdown report. `GET /sessions/{id}/report.html`
returns a standalone HTML report (inline CSS, no scripts or external assets) that can be
opened offline and printed or saved as PDF from the browser. Both are available to viewers
and include the hypothesis, ATT&CK mapping, step outcomes, evidence, expected evidence,
false-positive notes and recommended actions; the web UI downloads both.

## MITRE ATT&CK Catalog

The frontend MITRE catalog is generated from official MITRE ATT&CK Enterprise
STIX data. The generated file is checked in so the app works offline and builds
without downloading ATT&CK data.

Regenerate it with:

```bash
python scripts/generate_mitre_catalog.py
```

Source: https://github.com/mitre-attack/attack-stix-data

## Core Data Model

- `playbooks`: hunt hypothesis, severity, ATT&CK mapping, data sources, expected evidence, false positives, response recommendations.
- `playbook_steps`: ordered investigation steps.
- `playbook_queries`: Sigma, KQL, SPL, EQL, Wazuh, or other query starters.
- `hunt_sessions`: execution instances created from playbooks.
- `session_steps`: per-step execution status and analyst notes.
- `evidence_items`: evidence notes and artifact references tied to sessions.
- `hunt_schedules`: cron schedule, run parameters and `next_run_at`/`last_run_at` for a playbook.
- `hunt_runs`: run history (`manual`/`scheduled`, `completed`/`failed`, matched/evidence counters, error) linked to a schedule and its session.
- `case_handoffs`: received ThreatDock cases keyed by `case_key`, with the stored envelope and the linked session.
- `scheduler_leases`: short-lived database lease rows coordinating `/schedules/tick` across API replicas.
- `users` and `user_tokens`: accounts with a role, and their hashed login tokens.

## Roadmap

- ✅ Docker Compose deployment with PostgreSQL.
- ✅ MITRE ATT&CK catalog with Navigator export.
- ✅ Hunt session management with evidence tracking.
- ✅ Markdown report generation.
- ✅ Shared API token authentication.
- ✅ Per-user accounts and RBAC (viewer, analyst, admin).
- ✅ Playbook import/export as YAML.
- ✅ Scheduled hunt automation with cron backend, run history, a bounded worker and multi-replica lease coordination.
- ✅ Report export to HTML (print-ready; save as PDF from the browser).
- ⬜ Detection rule attachment and validation workflows.
- ✅ Elasticsearch query adapter (first SIEM integration; allowlisted and bounded).
- ✅ Splunk query adapter (second SIEM integration; allowlisted, read-only SPL and bounded).
- ✅ ThreatDock case handoff receiver (validated envelope + `security-findings` bundle; idempotent).
- ✅ Import `security-findings` v0.1 bundles (PagerWesi, KalaScan) as evidence.
- ⬜ Additional SIEM/EDR query adapters (Sentinel, EDR APIs, …).
- ⬜ Multi-tenant/workspace support.
- ⬜ Velociraptor integration for live endpoint hunting.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting guidance.

## License

This project is licensed under the [GNU General Public License v3.0](LICENSE).
