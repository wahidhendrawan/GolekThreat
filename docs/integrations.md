# Scheduled Hunts and Integrations

GolekThreat can run hunt playbooks on a cron schedule, execute their
Elasticsearch and Splunk queries with hard safety limits, and ingest findings
produced by other portfolio tools in the shared `security-findings` v0.1
format. It also receives ThreatDock case handoffs, turning a case envelope and
its findings bundle into a hunt session. This page covers configuration, the API
flow, safety boundaries and limitations.

## Scheduled Hunts

A **schedule** ties a playbook to a cron expression and the parameters of a
query run:

| Field | Meaning |
| --- | --- |
| `playbook_id` | Playbook to run; its steps are copied into each hunt session |
| `name` | Human label, shown in the session title (`Hunt: <playbook> (<schedule>)`) |
| `cron` | Five-field cron expression (or `@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly`) |
| `timezone` | `UTC` or a fixed offset such as `+07:00` (see below) |
| `analyst`, `scope` | Copied onto every session created by the schedule |
| `index_pattern` | Elasticsearch index/pattern override; `null` uses `GOLEK_ELASTIC_INDEX` (ignored for Splunk queries) |
| `lookback_hours` | Time window for the `@timestamp` range filter, 1–720 (default 24) |
| `max_results` | Maximum evidence items stored per run, 1–1000 (default 100) |
| `enabled` | Paused schedules keep their config but are skipped by `tick` |

`next_run_at` is computed in UTC and returned by the API. `last_run_at` is
updated whenever a run starts. Renaming a schedule or changing its playbook,
scope or limits does not move `next_run_at`; changing `cron`, `timezone`, or
toggling `enabled` does.

### Cron syntax

```text
minute hour day-of-month month day-of-week
```

- `*`, single values (`5`), lists (`1,15,30`), ranges (`9-17`), steps
  (`*/15`, `1-5/2`) and "start/step" (`5/10`) are supported.
- Month and weekday names are accepted (`jan`–`dec`, `sun`–`sat`, case-insensitive).
  Weekday `7` is Sunday.
- When both day-of-month and day-of-week are restricted (neither starts with
  `*`), a day matches if **either** matches, like Vixie cron. If either field
  starts with `*`, the other must match.
- `@hourly`, `@daily`/`@midnight`, `@weekly`, `@monthly` and `@yearly`/`@annually`
  are aliases.
- A schedule that can never fire (for example `0 0 31 2 *`) is rejected with
  `422`.

**Timezones** are `UTC` or a fixed offset (`+07:00`, `-05:30`; `+7` and `+0700`
are normalized). IANA names such as `Asia/Jakarta` are deliberately not
accepted: the API image is a slim image without an IANA timezone database, and
a fixed offset has the same meaning on every host and in every container. Use
`+07:00` for WIB. (Indonesia has no daylight saving time.)

### Running schedules

Two triggers execute a schedule:

1. **Manual** — `POST /schedules/{id}/run` returns the run immediately. A
   manual run does not shift `next_run_at`; it only updates `last_run_at`.
2. **Scheduled** — either the API's in-process worker or an external cron calls
   the tick endpoint.

The in-process worker is enabled with `GOLEK_SCHEDULER_ENABLED=true` (Compose
does this by default) and wakes every `GOLEK_SCHEDULER_INTERVAL_SECONDS`
(default 60). For an external cron, set `GOLEK_SCHEDULER_ENABLED=false` and
call the tick endpoint at least as often as the shortest schedule interval:

```bash
# Run every due schedule once. Analyst or admin token required.
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
  http://localhost:3000/api/schedules/tick
```

A tick returns `{"now": ..., "busy": false, "ran": 1, "runs": [...]}`. If a
previous tick is still running — on this replica or on another one — it returns
`busy: true` and runs nothing instead of overlapping. At most 20 due schedules
are started per tick; the rest stay due for the next tick. The tick endpoint
accepts the shared `GOLEK_API_TOKEN` (admin) as well as an analyst/user token.

`next_run_at` is advanced **before** the run executes, and a due slot is claimed
with a conditional `UPDATE` on its old `next_run_at`, so a slow or failed run is
not started twice by overlapping ticks, a restart or another replica. Missed
slots are not replayed in a burst; the next slot is computed from the current
time.

### Multiple API replicas

Ticks coordinate through the database, so several API replicas are safe even
when each runs the in-process worker:

- A short-lived lease row in `scheduler_leases` (`name = "schedules-tick"`) is
  acquired atomically before a tick queries due schedules. A replica that cannot
  acquire it reports `busy: true` and runs nothing.
- The lease TTL is `GOLEK_SCHEDULER_LEASE_SECONDS` (default 300, 10–3600). It is
  renewed before every due schedule and released when the tick ends, so a
  crashed replica releases its slot after at most the TTL.
- Each due schedule is additionally claimed with a conditional update of
  `next_run_at` (and only while `enabled` is true) before its session/run rows
  are created. If a lease expires during a long tick and a second replica starts
  ticking, the claim still prevents the same slot from running twice; the second
  replica skips schedules the first already claimed.

You can keep `GOLEK_SCHEDULER_ENABLED=true` on every replica, or disable it and
run one external cron against any replica; both patterns are supported. The
lease makes the in-process worker and external cron safe to combine.

### Run lifecycle and history

Each run creates a normal hunt session and a `hunt_runs` row:

| Run status | When | Session status |
| --- | --- | --- |
| `completed` | All configured queries succeeded, or the playbook has no runnable query | `completed` when at least one adapter query ran; `running` when the session is left for manual step execution |
| `failed` | Configuration error, limit exceeded, or any query failed | `running` (for the analyst to continue) |

- **All-or-nothing evidence:** all queries are executed first; matching
  documents are written only when every query succeeded. A failed run never
  leaves partial evidence that looks complete.
- `queries_executed`, `matched_total`, `evidence_created`, `message` and
  `error` explain what happened. `error` is empty on success.
- `GET /schedules/{id}/runs` returns the newest runs first; `GET /runs/{id}`
  fetches one. Deleting a schedule deletes its run history but keeps the hunt
  sessions. Deleting a session keeps the run with `session_id: null`.
- A playbook with a schedule cannot be deleted until its schedules are deleted
  (`409`). A playbook with sessions or schedules remains protected as before.

Example manual run:

```bash
TOKEN="$GOLEK_API_TOKEN"
# 1. Create a schedule for a playbook (use GET /playbooks for the id)
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://localhost:3000/api/schedules \
  -d '{"playbook_id":3,"name":"Hourly admin share hunt","cron":"0 * * * *",
       "timezone":"UTC","analyst":"Scheduled Analyst","scope":"Windows servers",
       "index_pattern":"logs-*","lookback_hours":24,"max_results":50}'

# 2. Run it now
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
  http://localhost:3000/api/schedules/1/run

# 3. Inspect history and the generated session
curl -fsS -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/schedules/1/runs
curl -fsS -H "Authorization: Bearer $TOKEN" http://localhost:3000/api/sessions/7
```

Sessions created by a run carry the playbook steps, the evidence the run
collected, and are included in `/sessions`, `/coverage`-independent reporting
and both report endpoints (`/sessions/{id}/report.md`, `/report.html`).

### YAML playbooks and query platforms

Schedules work with any playbook, including ones imported with
`POST /playbooks/import` or created in the UI. The runner executes queries whose
`platform` (case-insensitive) is one of:

- `Elastic`
- `Elasticsearch`
- `ES`
- `Splunk`
- `SPL`

Other platforms (`Sigma`, `KQL`, `EQL`, `Wazuh`, …) are ignored by the automated
runner and remain manual steps. Elasticsearch queries run only when
`GOLEK_ELASTIC_URL` is configured; Splunk queries run only when
`GOLEK_SPLUNK_URL` is configured. Unconfigured Splunk queries remain manual
work, so playbooks that used to be manual keep working; a playbook with only
those queries completes with a message explaining that Splunk is not
configured. If a playbook has Elastic and Splunk queries and both adapters are
configured, both run; evidence is all-or-nothing across both. If only Elastic is
configured, Elastic runs and the run message reports how many Splunk queries
were left for manual execution. Elasticsearch queries keep their original
behaviour: when `GOLEK_ELASTIC_URL` is empty, a playbook containing an Elastic
query fails the run with `"Elasticsearch is not configured..."`.

If a playbook has no Elastic or Splunk query at all, a run still creates the
session (for the analyst) and completes with `"No Elasticsearch queries in the
playbook; the session was created for manual execution."`

For example, the seeded playbook `gt-lat-001-admin-share` contains an `Elastic`
query and can be scheduled as-is; `gt-def-001-encoded-powershell` contains a
`Splunk` query that runs once the Splunk adapter is configured.

## Elasticsearch Adapter

The adapter is the first SIEM query integration. It sends a `query_string`
search bounded by a time range and stores matching documents as evidence.

### Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `GOLEK_ELASTIC_URL` | unset | Base URL, `http://` or `https://`, optional path prefix, no credentials/query/fragment |
| `GOLEK_ELASTIC_ALLOWED_HOSTS` | empty | Comma-separated exact `host` or `host:port` entries; the URL's host and port must match |
| `GOLEK_ELASTIC_API_KEY` | unset | Sent as `Authorization: ApiKey <value>`; never returned by the API |
| `GOLEK_ELASTIC_INDEX` | `*` | Default index or index pattern when a schedule has no `index_pattern` |
| `GOLEK_ELASTIC_TIMESTAMP_FIELD` | `@timestamp` | Field used for the range filter and sort |
| `GOLEK_ELASTIC_TIMEOUT_SECONDS` | `10` | Per-request timeout (0.1–30) plus total read deadline |
| `GOLEK_ELASTIC_MAX_RESULTS` | `100` | Upper bound on results fetched per query and evidence per run (1–1000) |
| `GOLEK_ELASTIC_MAX_RESPONSE_BYTES` | `5000000` | Refuse a response larger than this (1024–20,000,000) |
| `GOLEK_ELASTIC_MAX_QUERIES_PER_RUN` | `10` | Refuse a playbook with more Elastic queries than this (1–50) |
| `GOLEK_ELASTIC_MAX_QUERY_CHARS` | `10000` | Refuse a longer query string (1–50000) |

The adapter is optional. With `GOLEK_ELASTIC_URL` empty, manual runs of
playbooks without Elastic queries still work; runs with Elastic queries fail
cleanly with `"Elasticsearch is not configured..."`.

`GET /integrations/elasticsearch` (viewer role) reports the endpoint, allowlist
and limits for troubleshooting. It never returns the API key, and a malformed
URL that embeds credentials is not echoed back.

### Safety boundaries (SSRF and resource limits)

- **No request-controlled endpoint.** The URL comes only from server
  configuration. An analyst can choose an index pattern and a query, not a host.
- **Exact allowlist.** `GOLEK_ELASTIC_URL` must match an entry in
  `GOLEK_ELASTIC_ALLOWED_HOSTS`. A bare host only matches the scheme's default
  port (443 for https, 80 for http); `host:port` matches that exact port. There
  is no wildcard or CIDR matching. Looping back to itself or another service is
  only possible if the administrator explicitly allowlists that host.
- **No redirects.** A `3xx` answer is refused, so an allowlisted endpoint cannot
  forward the request elsewhere.
- **No environment proxies.** The adapter connects directly, ignoring
  `HTTP_PROXY`/`HTTPS_PROXY`, so a proxy cannot route past the allowlist.
- **Hostname allowlist, not IP pinning.** The allowlist compares the configured
  hostname and port; DNS resolution happens at request time. Point
  `GOLEK_ELASTIC_URL` at an IP literal or a hostname whose DNS you control if
  you need to rule out DNS rebinding.
- **URL hygiene.** Credentials in the URL, non-`http(s)` schemes, query strings,
  fragments and `..` path segments are rejected. TLS certificates are verified
  with the system trust store.
- **Index pattern allowlist.** Only letters, digits, `_`, `.`, `*` and `-` are
  allowed (max 255 chars, no `..`, no slashes or commas), so the value cannot
  escape the `_search` path.
- **Query in the body.** The query string is sent in the JSON POST body; it is
  not interpolated into a URL.
- **Bounded work.** Every request has a socket timeout and a total read
  deadline; responses are read with a byte cap; result size is capped; query
  count and query length are capped before the first request; queries whose
  `platform` is not Elastic are never executed. Each run stores at most
  `min(schedule.max_results, GOLEK_ELASTIC_MAX_RESULTS)` evidence items.
- **Server-side timeouts** (`"timed_out": true`) fail the run rather than
  silently returning partial hits.
- **Errors are sanitized** (HTTP status and the Elasticsearch reason, clipped);
  the API key is never included.

### What is executed and stored

For each Elastic query the adapter sends:

```json
{
  "size": 50,
  "track_total_hits": true,
  "sort": [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}],
  "query": {
    "bool": {
      "filter": [{"range": {"@timestamp": {"gte": "now-24h", "lte": "now"}}}],
      "must": [{"query_string": {"query": "<playbook query>"}}]
    }
  }
}
```

to `<base>/<index>/_search?ignore_unavailable=true&allow_no_indices=true`.
Missing matching indices therefore return zero hits instead of failing a
rolling-index hunt.

Each hit becomes one evidence item:

| Evidence field | Value |
| --- | --- |
| `title` | `Elasticsearch: <index>/<_id>` (clipped to 200 chars) |
| `artifact_ref` | `elasticsearch://<index>/<_id>` (clipped to 500 chars) |
| `note` | The playbook, query, document, timestamp, lookback, matched total, took and a pretty-printed JSON source excerpt (clipped to 8,000 chars) |

The same document matched by two queries is stored once (the first query wins)
while `matched_total` still sums each query's reported total. The run message
reports how many hits matched and how many were stored, for example
`"Executed 1 Elasticsearch query; 120 hits matched, 5 stored as evidence (limit 5)."`

### Limitations

- One Elasticsearch connection is configured per API instance. Per-schedule
  cluster routing is not implemented; run separate instances or extend the
  adapter if you need several clusters.
- Only `query_string` queries against one index pattern are supported; ES|QL,
  aggregations, field selection (`_source` filtering) and scripted fields are not
  exposed. Queries must therefore be valid Elasticsearch `query_string` syntax.
- Authentication is API key only. Basic auth, custom CA bundles and mTLS are
  not configurable yet.
- `matched_total` is the sum of each query's total; it can double-count
  documents that match more than one query in the same run.
- There is no automatic retry. A failed schedule slot is attempted again at the
  next scheduled slot; a failed manual run can be retried immediately.
- A run is synchronous inside the tick request. With the defaults, one run with
  the maximum query count can hold the tick lease for up to roughly
  `10 × 10` seconds of Elasticsearch upstream time (and the same again for
  Splunk); tune the timeout and query count if the reverse proxy in front of the
  API has a shorter timeout. A long tick renews the lease before each schedule;
  the per-schedule claim still prevents duplicate slots if the lease expires.
- Several API replicas are supported by the tick lease and conditional slot
  claim described under [Multiple API replicas](#multiple-api-replicas).
- Evidence notes are text clipped to fit the evidence API limits. The full
  source document remains in Elasticsearch; the note keeps the document
  reference and a large excerpt.

The adapter is unit-tested against a real loopback HTTP server that mimics
`_search`, including timeout, redirect, oversize-response and HTTP-error paths
(`backend/tests/test_elastic.py` and `backend/tests/fake_elastic.py`).

## Splunk Adapter

The Splunk adapter is the second SIEM query integration. Playbook queries on
the `Splunk` or `SPL` platform run as bounded one-shot SPL searches, and each
returned row is stored as hunt evidence.

### Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `GOLEK_SPLUNK_URL` | unset | Splunk management base URL, `http://` or `https://`, optional path prefix (for example a reverse proxy prefix), no credentials/query/fragment. Usually `https://splunk.example:8089` |
| `GOLEK_SPLUNK_ALLOWED_HOSTS` | empty | Comma-separated exact `host` or `host:port` entries; the URL's host and port must match |
| `GOLEK_SPLUNK_TOKEN` | unset | Splunk authentication token, sent as `Authorization: Bearer <value>`; required when `GOLEK_SPLUNK_URL` is set and never returned by the API. Use a read-only token |
| `GOLEK_SPLUNK_TIMEOUT_SECONDS` | `10` | Per-request timeout (0.1–30) plus total read deadline; also sent as the search's `max_time` |
| `GOLEK_SPLUNK_MAX_RESULTS` | `100` | Upper bound on results fetched per query and evidence per run (1–1000) |
| `GOLEK_SPLUNK_MAX_RESPONSE_BYTES` | `5000000` | Refuse a response larger than this (1024–20,000,000) |
| `GOLEK_SPLUNK_MAX_QUERIES_PER_RUN` | `10` | Refuse a playbook with more Splunk queries than this (1–50) |
| `GOLEK_SPLUNK_MAX_QUERY_CHARS` | `10000` | Refuse a longer SPL string (1–50000) |

The adapter is optional. With `GOLEK_SPLUNK_URL` empty, Splunk/SPL queries are
left for manual execution (and are listed as skipped when a run also executes
Elasticsearch queries). A configured but invalid Splunk setup (bad URL,
allowlist mismatch, missing token) fails the run cleanly before any request.

`GET /integrations/splunk` (viewer role) reports the endpoint, allowlist and
limits for troubleshooting. It never returns the token, and a malformed URL
that embeds credentials is not echoed back.

### Safety boundaries (SSRF, SPL and resource limits)

- **No request-controlled endpoint.** The URL comes only from server
  configuration. An analyst can choose an SPL query and the schedule lookback
  and result limit, not a host.
- **Exact allowlist.** `GOLEK_SPLUNK_URL` must match an entry in
  `GOLEK_SPLUNK_ALLOWED_HOSTS`. A bare host only matches the scheme's default
  port (443 for https, 80 for http); `host:port` matches that exact port. There
  is no wildcard or CIDR matching.
- **No redirects, no environment proxies.** A `3xx` answer is refused and the
  adapter connects directly, ignoring `HTTP_PROXY`/`HTTPS_PROXY`. TLS
  certificates are verified with the system trust store.
- **Hostname allowlist, not IP pinning.** DNS resolution happens at request
  time; point `GOLEK_SPLUNK_URL` at an IP literal or a hostname whose DNS you
  control if you need to rule out DNS rebinding.
- **URL hygiene.** Credentials in the URL, non-`http(s)` schemes, query strings,
  fragments and `..` path segments are rejected.
- **Token handling.** The token is sent only in the `Authorization` header and
  is never returned by the API or written to logs. Error messages are flattened,
  clipped to 400 characters and redact the token if an upstream error body
  echoes it.
- **SPL command allowlist by denylist.** Before any request, queries containing
  side-effect or out-of-band SPL commands are refused: `script`,
  `runshellscript`, `collect`, `delete`, `outputlookup`, `outputcsv`,
  `sendemail`, `sendalert`, `map`, `rest`, `dbxquery`, `mcollect`,
  `meventcollect`, `tscollect`, `crawl`, `dump`, `archive`, `copy`, `move`,
  `localop`, `summary`, `inputcsv` and `loadjob`. Commands are detected at pipe
  boundaries outside quoted strings (including subsearches), so an `| eval
  note="| delete"` string is not falsely rejected. The command denylist is a
  defence-in-depth layer; a read-only Splunk token remains the primary control.
- **Bounded work.** Every request has a socket timeout and total read deadline;
  responses are read with a byte cap; `max_count` and `max_time` bound the
  server-side search; query count and length are capped before the first
  request. A run stores at most
  `min(schedule.max_results, GOLEK_SPLUNK_MAX_RESULTS)` results per query and
  at most `min(schedule.max_results, configured adapter limits)` evidence items
  overall. When both adapters run, the tighter adapter limit applies to the
  combined evidence count.
- **Error handling.** HTTP errors and SPL `ERROR`/`FATAL` messages fail the run
  with a sanitized message. A response that contains only preview rows is
  refused because the search did not finish.

### What is executed and stored

For each Splunk/SPL query the adapter sends a form-encoded `POST` to
`<base>/services/search/jobs`:

```text
search=search index=security user=svc-backup
exec_mode=oneshot
output_mode=json
earliest_time=-24h
latest_time=now
max_count=50
max_time=10
```

The search string is sent as the `search` form field (never in the URL). A
query that does not already start with `search` or `|` is prefixed with
`search `; a leading generating command such as `| tstats ...` and an existing
`search ...` prefix are kept as written. `earliest_time`/`latest_time` apply
the schedule lookback (1–720 hours); time modifiers inside the SPL also apply.
`output_mode=json` returns a stream of JSON documents containing `result`,
`results` or `messages`, which the adapter parses line by line.

Each result row becomes one evidence item:

| Evidence field | Value |
| --- | --- |
| `title` | `Splunk: <index>/<event id>` (clipped to 200 chars) |
| `artifact_ref` | `splunk://<index>/<event id>` (clipped to 500 chars) |
| `note` | The playbook, query, document, `_time`, lookback, matched total, took and a pretty-printed JSON row excerpt (clipped to 8,000 chars) |

The event id is `<_bkt>:<_cd>` when Splunk provides those fields (stable for
the same event), otherwise `serial:<_serial>`, otherwise a SHA-256 prefix of
the canonical row. Events from the same search therefore keep stable artifact
references. The same row returned by two queries is stored once (the first
query wins) while `matched_total` still sums each query's reported count.

Because a one-shot stream does not report an exact total, `matched_total` for a
Splunk run is the number of result rows returned within `max_count`; it can be
lower than the true number of matching events. `took` is reported as `unknown`.

### Limitations

- One Splunk management connection is configured per API instance.
  Per-schedule cluster routing is not implemented.
- Token authentication only. Basic auth, session keys, custom CA bundles and
  mTLS are not configurable; Splunk Cloud deployments must enable REST API
  access and allowlist the API's source IP.
- `index_pattern` on a schedule applies only to Elasticsearch. A Splunk query
  owns its `index=` clause; use the SPL query to choose indexes.
- One-shot searches stream results and are not retained on the Splunk side.
  There is no automatic retry; a failed slot is attempted again at the next
  scheduled slot.
- The adapter does not paginate. `max_count` and `GOLEK_SPLUNK_MAX_RESULTS` cap
  the returned rows; use an SPL aggregation or a narrower query to summarise
  larger result sets.
- The SPL pipe-command denylist covers the documented dangerous commands but
  cannot prove a query is harmless. Run GolekThreat with a read-only Splunk
  token scoped to the indexes and knowledge objects hunters need.
- `matched_total` counts returned rows, not all matching events (see above).
- The adapter is unit-tested against a loopback HTTP server that mimics
  `search/jobs`, including form/header assertions, timeout, redirect,
  oversize-response, HTTP-error, preview-only and malformed-stream paths
  (`backend/tests/test_splunk.py` and `backend/tests/fake_splunk.py`).

## ThreatDock Case Handoff Receiver

ThreatDock can hand a triaged alert case to GolekThreat with a
`threatdock.case.handoff` webhook: a case envelope around a
`security-findings` v0.1 bundle. The receiver turns that case into a hunt
session and imports its findings as evidence. The delivering side's contract is
documented in
[ThreatDock's handoff guide](https://github.com/wahidhendrawan/ThreatDock/blob/main/docs/ALERT_TRIAGE_HANDOFF.md).

### Endpoint and authentication

```http
POST /integrations/threatdock/handoffs
Authorization: Bearer <token>
Content-Type: application/json
```

Point ThreatDock's GolekThreat handoff webhook URL at
`https://<golekthreat-host>/api/integrations/threatdock/handoffs` and set its
`GOLEKTHREAT_HANDOFF_TOKEN` to a token GolekThreat accepts. ThreatDock applies
its own outbound policy (HTTPS, allowlisted host, public address) to that URL.

Accepted bearer tokens:

| Token | Result |
| --- | --- |
| `GOLEK_THREATDOCK_HANDOFF_TOKEN` (optional, at least 16 characters) | Dedicated analyst-scoped token accepted **only** by the handoff receiver route |
| Shared `GOLEK_API_TOKEN` | Accepted (admin identity) |
| An `analyst` or `admin` user token from `POST /auth/login` | Accepted |
| A `viewer` user token | `403` |
| Missing or invalid token | `401` |

The dedicated token keeps ThreatDock from holding the shared admin token: it
cannot create playbooks, read other routes or administer users. Configure it on
the GolekThreat side and use the same value in ThreatDock's
`GOLEKTHREAT_HANDOFF_TOKEN`.

### Envelope

The receiver accepts the envelope ThreatDock builds (including the `source`
object emitted as `{ "name": ... }` by ThreatDock's `buildHandoff`, as well as
the documented `{ "tool": ... }` form):

```json
{
  "event": "threatdock.case.handoff",
  "handoff": {
    "version": "1.0",
    "case_key": "TD-20261224-A1B2C3",
    "title": "CVE-2026-1111",
    "destination": "golekthreat",
    "notes": "Escalated from triage",
    "severity": "critical",
    "created_at": "2026-12-24T12:00:00.000Z",
    "created_by": "Test Analyst",
    "alert_count": 2,
    "source_alert_ids": [42, 43],
    "summary": { "total": 2, "by_status": {}, "by_severity": {} },
    "filters": { "group_key": "cve:CVE-2026-1111" },
    "source": { "name": "ThreatDock", "version": "1.0.0", "url": "https://github.com/wahidhendrawan/ThreatDock" }
  },
  "bundle": {
    "schema_version": "0.1",
    "generated_at": "2026-12-24T12:00:00.000Z",
    "source": { "tool": "ThreatDock", "version": "1.0.0" },
    "findings": [],
    "evidence": [],
    "summary": {}
  }
}
```

Validation:

- `event` must be exactly `threatdock.case.handoff`.
- `handoff.version` must be `1.0`; `case_key` must match
  `^[A-Za-z0-9][A-Za-z0-9._:-]{1,119}$`; `title` is 1–200 characters;
  `created_at` is RFC 3339 with a UTC offset; `alert_count` is 0–500;
  `source_alert_ids` contains positive integers; `notes` is at most 2,000
  characters. `severity`, `created_by`, `source` and `filters` are optional.
- `bundle` is validated with the same strict `security-findings` v0.1 validator
  used by `POST /sessions/{id}/evidence/import` (closed records, enums,
  patterns, timestamps, referential integrity and summary counters). Invalid
  bundles return `422` and write nothing.
- Unknown **envelope** fields are ignored so ThreatDock can add fields without
  breaking older receivers; unknown **bundle/finding/evidence** fields are still
  rejected.
- The whole envelope is limited to 2,500,000 characters.

### Idempotency

`case_key` is unique in `case_handoffs`. The receiver inserts the case row
before creating any session or evidence rows, so two racing deliveries cannot
both create a session:

- First delivery: `201 Created`, `status: "created"`.
- Same `case_key` again: `200 OK`, `status: "duplicate"`, returning the stored
  case and its original `session_id`. The stored case, session and evidence are
  not modified, even if the second payload differs.

ThreatDock's handoff delivery is at-most-once per POST; a retry after a timeout
where the receiver actually accepted the payload is therefore safe and returns
the existing case.

### What is created

1. A dedicated playbook with slug `threatdock-case-handoff` is created once on
   first use (title `ThreatDock Case Handoff`, three triage steps, no queries).
   An existing playbook with that slug is reused.
2. A hunt session is created with:
   - title `ThreatDock <case_key>: <title>`,
   - analyst from `handoff.created_by`, falling back to `ThreatDock`,
   - scope containing the case key, destination, alert count, source alert ids
     and notes,
   - the playbook steps (pending) and status `running` for the analyst to work.
3. Each bundle finding becomes one evidence item using the same mapping as
   `POST /sessions/{id}/evidence/import`: title `[<severity>] <title>`, artifact
   `security-findings:<finding id>`, and a note with finding details and linked
   evidence records. An empty bundle is valid and creates a session with no
   evidence.
4. The full envelope is stored as JSON in `case_handoffs.payload` with a
   SHA-256 digest; `severity` is taken from the handoff or the highest finding,
   and `source` from the handoff source or the bundle source.

Response (`201` or `200` for a duplicate):

```json
{
  "id": 1,
  "case_key": "TD-20261224-A1B2C3",
  "source": "ThreatDock",
  "title": "CVE-2026-1111",
  "destination": "golekthreat",
  "severity": "critical",
  "playbook_id": 4,
  "session_id": 9,
  "findings_total": 2,
  "evidence_created": 2,
  "evidence_skipped": 0,
  "received_by": "threatdock-handoff",
  "received_at": "2026-12-24T12:00:01.000Z",
  "status": "created"
}
```

Other endpoints (viewer role):

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/integrations/threatdock/handoffs?limit=100` | List received cases newest first (metadata only; `limit` 1–500) |
| `GET` | `/integrations/threatdock/handoffs/{case_key}` | One case with its stored envelope payload (`404` when unknown) |

The case trail survives session deletion: `case_handoffs.session_id` becomes
`null` while the stored payload and metadata remain. A handoff playbook with
sessions stays protected from deletion like any other playbook.

### Limitations

- One case_key maps to one hunt session; a re-delivered case never creates a
  second session or updates the first.
- There is no reverse status sync: triage updates in GolekThreat (step status,
  evidence notes, session status) are not pushed back to ThreatDock.
- Authentication is a bearer token only; handoff payloads are not individually
  signed or HMAC-verified. Use a dedicated token, TLS and ThreatDock's
  allowlisted outbound path.
- The receiver trusts the bundle's `source` and finding metadata after schema
  validation; it does not re-verify hashes/size against the content.
- The full envelope is stored in one `TEXT` column (bounded by the 2.5M-character
  request limit); there is no archive/retention job for `case_handoffs` yet.
- Handoff creation is synchronous inside the request; a very large bundle
  (hundreds of findings with long evidence) makes the webhook response slower,
  and ThreatDock's webhook timeout is 10 seconds.
- The auto-created playbook owns a MITRE mapping (`Discovery` / `T1082`) and
  counts toward `/coverage`; rename or edit it like any playbook if your
  organisation prefers a different mapping.

## Importing `security-findings` Bundles

`POST /sessions/{id}/evidence/import` accepts a bundle in the shared
[`security-findings`](https://github.com/wahidhendrawan/security-findings) v0.1
format (the output of the PagerWesi and KalaScan adapters) and attaches its
findings to a hunt session as evidence. The reference repository is read-only
for GolekThreat; only the documented v0.1 contract is used.

```bash
# Preview without writing
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://localhost:3000/api/sessions/7/evidence/import \
  -d "$(jq -c '{bundle: ., dry_run: true}' bundle-pagerwesi.json)"

# Import for real
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://localhost:3000/api/sessions/7/evidence/import \
  -d "$(jq -c '{bundle: .}' bundle-pagerwesi.json)"
```

### Validation

The bundle is validated against the security-findings v0.1 contract before any
database write: closed `Bundle`, `Finding` and `Evidence` objects, required
fields, enums, ID and hash patterns, RFC 3339 timestamps with a UTC offset,
asset shapes, identifier patterns, unique lists, and the referential checks the
JSON Schema cannot express:

- finding and evidence IDs are unique within the bundle;
- every evidence ID referenced by a finding exists;
- every evidence record is referenced by at least one finding;
- `evidence.finding_id`, when present, names a finding that references that
  evidence, and the evidence is referenced by only that finding;
- `summary.total`, `summary.by_status` and `summary.by_severity` match the
  findings.

Invalid bundles return `422` with a description of the first problems and write
nothing. Limits: 500 findings, 2,000 evidence records and 2,000,000 characters
per request (the bundle is sent inside `{"bundle": {…}, "dry_run": false}`).
Empty bundles are valid and are a no-op.

### Mapping

One finding becomes one evidence item on the session:

| Evidence field | Value |
| --- | --- |
| `title` | `[<severity>] <finding title>` (clipped to 200 chars) |
| `artifact_ref` | `security-findings:<finding id>` |
| `note` | Finding ID, source tool/version/URL, title, severity, status, category, timestamps, asset, identifiers, description, remediation, references, attributes, and each linked evidence record with kind, summary, asset, reference, hash, size, metadata and content |

Mapping details:

- Evidence content is clipped to 4,000 characters per record; metadata and
  finding attributes are clipped to 1,500 characters of compact JSON; the final
  note is clipped to the evidence API limit of 20,000 characters. A clipped
  section ends with `... [truncated]`. The original bundle remains the source of
  truth.
- `hash`, `size_bytes`, `metadata` and `attributes` are preserved as reported;
  GolekThreat does not recompute or verify them.
- Re-importing the same bundle is safe: findings whose
  `security-findings:<finding id>` artifact reference already exists on the
  session are skipped (`action: "skipped"`). A finding already added manually
  with the same artifact reference is also skipped.
- `dry_run: true` returns the planned actions and writes nothing. `created` and
  `skipped` describe the plan or result for this request.

The response lists every finding with its `finding_id`, `title`, `severity`,
`artifact_ref` and `action`. Imported evidence shows up in the session evidence
list and in both Markdown and HTML reports. Import requires the analyst role;
viewers can read the evidence and reports.

### Limitations

- The importer is a consumer of v0.1 bundles only; older/future schema versions
  are rejected rather than guessed.
- There is no cross-bundle deduplication beyond the artifact reference on one
  session, and no automatic triage/status sync back to the producing tool (the
  finding status is kept in the note).
- The bundle contract's `attributes` and `metadata` bags are free-form and
  rendered as clipped JSON; they are not interpreted.
- Evidence is attached to a session explicitly; the importer does not create a
  session or playbook on its own.
- Uploading very large bundles is bounded by the 2,000,000-character request
  limit, not by a streaming parser.
