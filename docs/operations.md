# Operations

## Start the Stack

```bash
cp .env.example .env  # then set GOLEK_API_TOKEN and POSTGRES_PASSWORD
docker compose up --build
```

## Upgrading from PostgreSQL 16

The stack now runs PostgreSQL 19. Since PostgreSQL 18 the official image stores
data in a major-version-specific directory under `/var/lib/postgresql` (for 19,
`/var/lib/postgresql/19/docker`) and mounts the volume there instead of at
`/var/lib/postgresql/data`. A `postgres_data` volume created by the previous
PostgreSQL 16 image is not read by PostgreSQL 19; the new image initialises an
empty database in the same volume. Dump and restore the data when upgrading:

```bash
# On the previous PostgreSQL 16 checkout
docker compose up -d postgres
docker compose exec -T postgres pg_dump -U golek -d golekthreat > golekthreat.sql
docker compose down

# On this checkout with PostgreSQL 19
docker compose up -d postgres
docker compose exec -T postgres psql -U golek -d golekthreat < golekthreat.sql
docker compose up --build
```

## Useful Commands

```bash
docker compose ps
docker compose logs --tail=200 --no-color
docker compose logs --tail=200 --no-color api frontend
```

## Health Checks

```bash
curl http://localhost:3000/api/health
curl -H "Authorization: Bearer $GOLEK_API_TOKEN" http://localhost:3000/api/playbooks
```

## Database Access

```bash
docker compose exec postgres psql -U golek -d golekthreat
```

## Backup Playbooks and Reports

Playbooks are portable as YAML. Export the whole library before upgrades or
experiments, and import it into another instance when needed:

```bash
TOKEN="$GOLEK_API_TOKEN"

# Back up every playbook
curl -fsS -H "Authorization: Bearer $TOKEN" \
  http://localhost:3000/api/playbooks/export.yaml -o golekthreat-playbooks.yaml

# Check an edited file without writing anything
curl -fsS -X POST http://localhost:3000/api/playbooks/import \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "$(jq -Rs '{yaml: ., dry_run: true}' golekthreat-playbooks.yaml)"

# Restore: skip playbooks that already exist, or use "update" to overwrite them
curl -fsS -X POST http://localhost:3000/api/playbooks/import \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "$(jq -Rs '{yaml: ., on_conflict: "skip"}' golekthreat-playbooks.yaml)"
```

`on_conflict` defaults to `fail`, which returns `409` and writes nothing when any
slug already exists. Imports are validated as one batch, so a bad entry never leaves
a half-imported library.

Session reports are available as Markdown and as a standalone HTML file:

```bash
curl -fsS -H "Authorization: Bearer $TOKEN" \
  http://localhost:3000/api/sessions/1/report.md -o hunt-1.md
curl -fsS -H "Authorization: Bearer $TOKEN" \
  http://localhost:3000/api/sessions/1/report.html -o hunt-1.html
```

The HTML report has no scripts or external assets, so it opens offline and can be
printed or saved as PDF from a browser. The web UI has the same download buttons.

## Scheduled Hunts, Elasticsearch and Splunk

Set the optional variables in `.env`, then recreate the API container so they
are picked up (`docker compose up -d --build api`):

```dotenv
# Built-in worker (Compose default: enabled, 60s)
GOLEK_SCHEDULER_ENABLED=true
GOLEK_SCHEDULER_INTERVAL_SECONDS=60
# Database lease coordinating ticks across API replicas (seconds)
GOLEK_SCHEDULER_LEASE_SECONDS=300

# Optional Elasticsearch adapter; leave GOLEK_ELASTIC_URL empty to disable it
GOLEK_ELASTIC_URL=https://es.example.internal:9200
GOLEK_ELASTIC_ALLOWED_HOSTS=es.example.internal:9200
GOLEK_ELASTIC_API_KEY=<elasticsearch-api-key>
GOLEK_ELASTIC_INDEX=logs-*
GOLEK_ELASTIC_TIMEOUT_SECONDS=10
GOLEK_ELASTIC_MAX_RESULTS=100

# Optional Splunk adapter; leave GOLEK_SPLUNK_URL empty to keep Splunk/SPL queries manual
GOLEK_SPLUNK_URL=https://splunk.example.internal:8089
GOLEK_SPLUNK_ALLOWED_HOSTS=splunk.example.internal:8089
GOLEK_SPLUNK_TOKEN=<read-only-splunk-token>
GOLEK_SPLUNK_TIMEOUT_SECONDS=10
GOLEK_SPLUNK_MAX_RESULTS=100

# Optional dedicated token for the ThreatDock case handoff receiver
GOLEK_THREATDOCK_HANDOFF_TOKEN=<at-least-16-characters>
```

The endpoint is only ever read from configuration. `GOLEK_ELASTIC_ALLOWED_HOSTS`
must list the exact `host:port` (or a bare `host` for the scheme's default port);
anything else is refused before a request is made. The API key is sent as
`Authorization: ApiKey …` and is never returned by the API or written to logs.
Redirects and environment proxies are refused.

Check the effective settings without exposing the key:

```bash
curl -fsS -H "Authorization: Bearer $GOLEK_API_TOKEN" \
  http://localhost:3000/api/integrations/elasticsearch
curl -fsS -H "Authorization: Bearer $GOLEK_API_TOKEN" \
  http://localhost:3000/api/integrations/splunk
```

Create a schedule for a playbook (the seeded `gt-lat-001-admin-share` playbook
has an `Elastic` query) and run it:

```bash
TOKEN="$GOLEK_API_TOKEN"

curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://localhost:3000/api/schedules \
  -d '{"playbook_id":3,"name":"Hourly admin share hunt","cron":"0 * * * *",
       "timezone":"UTC","analyst":"Scheduled Analyst","scope":"Windows servers",
       "index_pattern":"logs-*","lookback_hours":24,"max_results":50}'

# Run now (manual trigger) and inspect the outcome
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
  http://localhost:3000/api/schedules/1/run
curl -fsS -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/schedules/1/runs
```

`POST /schedules/{id}/run` returns `201` even when the run itself ends
`status: "failed"`; read `error` and `message` on the run. A failed run leaves
the session `running` with no evidence, and a run with no Elastic queries
completes but leaves the session `running` for manual execution.

### External cron instead of the in-process worker

For an external cron (or if you prefer cron to own the timing):

```dotenv
GOLEK_SCHEDULER_ENABLED=false
```

Then call the tick endpoint at least as often as the shortest schedule interval:

```cron
* * * * * curl -fsS -X POST -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/schedules/tick >/dev/null
```

The response looks like `{"now": "...", "busy": false, "ran": 1, "runs": [...]}`.
`busy: true` means another tick is still running, on this replica or another
one. A tick starts at most 20 due schedules, claims each slot with a
conditional `next_run_at` update and advances it before executing, so a slow
run is not started twice and missed slots are not replayed in a burst.

### Multiple API replicas

`/schedules/tick` (and the in-process worker, which calls the same function) is
safe with several API replicas:

- A database lease in `scheduler_leases` serialises ticks. The owner renews it
  before each due schedule and releases it when the tick ends;
  `GOLEK_SCHEDULER_LEASE_SECONDS` (default 300, 10–3600) bounds how long a
  crashed replica can hold it.
- Each due slot is also claimed with a conditional update of `next_run_at`, so
  even a lease expiry during a long tick cannot make two replicas run the same
  slot. A replica that finds a slot already claimed skips it.
- You can keep the in-process worker enabled on every replica, or disable it
  and point one external cron at any replica. Both patterns are supported and
  can be combined.

### Troubleshooting a run

| Run `error` | Likely cause |
| --- | --- |
| `Elasticsearch is not configured...` | `GOLEK_ELASTIC_URL` is empty in the API container |
| `GOLEK_ELASTIC_URL host ... is not in GOLEK_ELASTIC_ALLOWED_HOSTS` | URL and allowlist do not match exactly (port too) |
| `Elasticsearch returned HTTP 401/403` | missing/invalid `GOLEK_ELASTIC_API_KEY` |
| `Elasticsearch returned HTTP 404` | index/pattern is wrong (missing indices are ignored) |
| `Elasticsearch request timed out after ...` | raise `GOLEK_ELASTIC_TIMEOUT_SECONDS` or narrow the query/lookback |
| `Playbook has N Elasticsearch queries; the limit is ...` | reduce queries or raise `GOLEK_ELASTIC_MAX_QUERIES_PER_RUN` |
| `Elasticsearch response exceeded the ...-byte limit` | page/size is too large; lower `max_results` or raise `GOLEK_ELASTIC_MAX_RESPONSE_BYTES` |
| `Splunk is not configured...` (run message, not an error) | `GOLEK_SPLUNK_URL` is empty; the run completed with the session left for manual work |
| `GOLEK_SPLUNK_URL host ... is not in GOLEK_SPLUNK_ALLOWED_HOSTS` | URL and allowlist do not match exactly (port too) |
| `GOLEK_SPLUNK_TOKEN is not set...` | set `GOLEK_SPLUNK_TOKEN` to a Splunk authentication token |
| `Splunk returned HTTP 401/403` | token invalid, expired or lacks search permissions |
| `Splunk request timed out after ...` | raise `GOLEK_SPLUNK_TIMEOUT_SECONDS` or narrow the SPL/lookback |
| `Invalid Splunk query: SPL command '...' is not allowed` | remove the refused SPL command; use a read-only search query |
| `Splunk returned only preview results...` | the search did not finish; narrow it or raise the timeout |
| `Playbook has N Splunk queries; the limit is ...` | reduce queries or raise `GOLEK_SPLUNK_MAX_QUERIES_PER_RUN` |
| `Splunk response exceeded the ...-byte limit` | lower `max_results` or raise `GOLEK_SPLUNK_MAX_RESPONSE_BYTES` |

The API logs the scheduler's summary (`Scheduled hunts: N run(s) started`) and
unexpected failures. Run records, including `error`, are available through the
API and are preserved when the schedule exists.

### Receiving ThreatDock case handoffs

Point ThreatDock's GolekThreat webhook at
`https://<golekthreat-host>/api/integrations/threatdock/handoffs` and set its
`GOLEKTHREAT_HANDOFF_TOKEN` to the same value as
`GOLEK_THREATDOCK_HANDOFF_TOKEN` (or to the shared `GOLEK_API_TOKEN` or an
analyst token if you do not use a dedicated token). A successful delivery
creates a hunt session and evidence:

```bash
curl -fsS -X POST -H "Authorization: Bearer $GOLEK_THREATDOCK_HANDOFF_TOKEN" \
  -H 'Content-Type: application/json' --data @handoff.json \
  http://localhost:3000/api/integrations/threatdock/handoffs

# Inspect received cases (metadata, then the stored envelope)
curl -fsS -H "Authorization: Bearer $GOLEK_API_TOKEN" \
  http://localhost:3000/api/integrations/threatdock/handoffs
curl -fsS -H "Authorization: Bearer $GOLEK_API_TOKEN" \
  http://localhost:3000/api/integrations/threatdock/handoffs/TD-20261224-A1B2C3
```

The first delivery returns `201` with `status: "created"`; redelivering the same
`case_key` returns `200` with `status: "duplicate"` and the original session.
See [integrations.md](integrations.md) for the envelope, validation and
mapping.

### Importing `security-findings` bundles

```bash
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://localhost:3000/api/sessions/1/evidence/import \
  -d "$(jq -c '{bundle: ., dry_run: true}' bundle-pagerwesi.json)"
```

Imported findings become evidence on the session, with artifact references
`security-findings:<finding id>`; re-importing the same bundle skips them.
Invalid bundles return `422` and write nothing. See
[integrations.md](integrations.md) for the validation rules, mapping and limits.

## Reset Local Data

This removes all local PostgreSQL data for the Compose project.

```bash
docker compose down -v
docker compose up --build
```

## Production Hardening Checklist

- Add per-user accounts and RBAC (the API uses one shared bearer token).
- Put the app behind TLS.
- Use managed PostgreSQL or persistent encrypted volumes.
- Rotate `GOLEK_API_TOKEN` and the database password.
- Use a dedicated, read-only Elasticsearch API key and keep
  `GOLEK_ELASTIC_ALLOWED_HOSTS` to the exact cluster host:port. Do not put
  credentials in `GOLEK_ELASTIC_URL`; they are rejected.
- Use a dedicated, read-only Splunk authentication token and keep
  `GOLEK_SPLUNK_ALLOWED_HOSTS` to the exact management host:port. Do not put
  credentials in `GOLEK_SPLUNK_URL`; they are rejected.
- Use `GOLEK_THREATDOCK_HANDOFF_TOKEN` for the handoff receiver instead of
  sharing `GOLEK_API_TOKEN` with ThreatDock, and send handoffs over HTTPS.
- Multiple API replicas are supported: ticks coordinate through the database
  lease and conditional slot claims. Review `GOLEK_SCHEDULER_LEASE_SECONDS` if
  runs can take longer than its default.
- Configure backups and recovery testing.
- Add audit logging for playbook/session/evidence changes.
