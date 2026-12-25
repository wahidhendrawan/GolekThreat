# Changelog

All notable changes to GolekThreat are documented here.

## Unreleased

- Added the ThreatDock case handoff receiver: `POST /integrations/threatdock/handoffs`
  accepts the `threatdock.case.handoff` envelope around a `security-findings` v0.1
  bundle, validates both, and creates one hunt session plus findings evidence per
  `case_key`. Deliveries are idempotent by `case_key` (`200` on a duplicate, `201`
  on creation), the envelope is kept as a case trail, and an optional dedicated
  `GOLEK_THREATDOCK_HANDOFF_TOKEN` limits ThreatDock to an analyst-scoped receiver
  route. `GET /integrations/threatdock/handoffs` and
  `GET /integrations/threatdock/handoffs/{case_key}` expose the case trail.
- Added the second SIEM adapter: playbook queries on the `Splunk`/`SPL` platform run
  as bounded one-shot searches against an allowlisted Splunk management endpoint
  (`GOLEK_SPLUNK_URL` + exact `GOLEK_SPLUNK_ALLOWED_HOSTS`, bearer
  `GOLEK_SPLUNK_TOKEN`). The adapter refuses redirects and env proxies, rejects
  side-effect SPL commands (`script`, `delete`, `collect`, `outputlookup`, `rest`,
  `sendemail`, …), validates query length/count, and enforces timeout, `max_count`,
  `max_time`, response-size and result caps; rows become evidence with
  `splunk://<index>/<event id>` artifact references. Unconfigured Splunk queries
  remain manual, so existing playbooks keep working. `GET /integrations/splunk`
  reports configuration without the token.
- Scheduled ticks now coordinate across API replicas: `/schedules/tick` acquires a
  short-lived `scheduler_leases` row (`GOLEK_SCHEDULER_LEASE_SECONDS`, default 300)
  and each due schedule is claimed with a conditional `next_run_at` update before
  its session/run rows are created. Concurrent ticks report `busy: true`; a lease
  that expires during a long tick cannot cause the same slot to run twice. Both the
  in-process worker and external cron are safe with several API replicas.
- Added scheduled hunts: `POST /schedules`, `GET/PATCH/DELETE /schedules/{id}`,
  `POST /schedules/{id}/run`, `GET /schedules/{id}/runs`, `GET /runs/{id}` and
  `POST /schedules/tick`. Schedules use a dependency-free five-field cron parser
  (UTC or fixed offsets such as `+07:00`), track `next_run_at`/`last_run_at`,
  and create a hunt session plus a `hunt_runs` history record per run. An
  opt-in in-process worker (`GOLEK_SCHEDULER_ENABLED`) and an external
  `/schedules/tick` entry point share the same bounded tick.
- Added the first SIEM query adapter: playbook queries on the `Elastic`,
  `Elasticsearch` or `ES` platform run against an allowlisted Elasticsearch
  endpoint (`GOLEK_ELASTIC_URL` + exact `GOLEK_ELASTIC_ALLOWED_HOSTS`). The
  adapter refuses redirects and env proxies, validates index patterns, sends
  queries in a POST body and enforces timeout, query length/count, result-size
  and response-size limits; matching documents become evidence. Matching
  results are written only when every query succeeds, and identical documents
  matched by multiple queries are stored once.
- Added `POST /sessions/{id}/evidence/import` for `security-findings` v0.1
  bundles (PagerWesi, KalaScan). Bundles are validated against the shared
  contract (closed records, enums, patterns, timestamps, referential integrity
  and summary counters) and mapped to one evidence item per finding with
  artifact `security-findings:<finding id>`; `dry_run` previews, re-imports
  skip existing findings, and invalid bundles write nothing.
- Added `GET /integrations/elasticsearch` (endpoint, allowlist and limits for
  viewers; never the API key) and documented scheduling/integrations in
  `docs/integrations.md`, `docs/architecture.md` and `docs/operations.md`.
- Compose now passes the optional scheduler and Elasticsearch variables through
  to the API container; the API key and URL are never exposed by the API.
- Added YAML playbook interchange: `GET /playbooks/export.yaml`,
  `GET /playbooks/{id}/export.yaml`, and `POST /playbooks/import` with batch
  validation, `dry_run` preview and `fail`/`skip`/`update` conflict modes. The web
  UI can import a YAML file and export one playbook or the whole library.
- Added `GET /sessions/{id}/report.html`, a standalone print-ready HTML report next
  to the Markdown report, and download buttons for both in the web UI.
- PostgreSQL 19 in Docker Compose. The database volume is now mounted at
  `/var/lib/postgresql`, where PostgreSQL 18+ keeps its data; existing
  PostgreSQL 16 volumes need a dump and restore (see `docs/operations.md`).
- Fixed: editing a playbook that already had hunt sessions failed on PostgreSQL (foreign key
  from `session_steps.playbook_step_id`); the column is dropped automatically at startup.
- Login is rate limited (10 failures lock a username for 15 minutes) and user tokens expire
  after 30 days. Request fields now have size limits matching the database columns, and
  steps, queries and evidence refuse empty titles and bodies.
- `scripts/sync_detection_rules.py` now emits valid `POST /playbooks` bodies and can push
  them with `--push`.
- Added user accounts with viewer, analyst and admin roles: `POST /auth/login` issues a
  bearer token, `POST /auth/logout` revokes it, admins manage users under `/users`, and
  the web UI signs in with a username and password. The first admin comes from
  `GOLEK_ADMIN_PASSWORD`; the shared `GOLEK_API_TOKEN` still works and acts as an admin.
- Added professional repository metadata, CI, docs, tests, and contribution guidance.

## 0.1.0

- Added Docker Compose stack for React, FastAPI, and PostgreSQL.
- Added threat hunt management console.
- Added playbook CRUD, session CRUD, evidence CRUD, and Markdown reports.
- Added generated MITRE ATT&CK Enterprise technique catalog for playbook mapping.
