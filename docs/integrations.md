# Scheduled Hunts and Integrations

GolekThreat can run hunt playbooks on a cron schedule, execute their
Elasticsearch queries with hard safety limits, and ingest findings produced by
other portfolio tools in the shared `security-findings` v0.1 format. This page
covers configuration, the API flow, safety boundaries and limitations.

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
| `index_pattern` | Elasticsearch index/pattern override; `null` uses `GOLEK_ELASTIC_INDEX` |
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
(default 60). For an external cron (or a deployment with several API
replicas), set `GOLEK_SCHEDULER_ENABLED=false` and call the tick endpoint at
least as often as the shortest schedule interval:

```bash
# Run every due schedule once. Analyst or admin token required.
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
  http://localhost:3000/api/schedules/tick
```

A tick returns `{"now": ..., "busy": false, "ran": 1, "runs": [...]}`. If a
previous tick is still running, it returns `busy: true` and runs nothing instead
of overlapping. At most 20 due schedules are started per tick; the rest stay
due for the next tick. The tick endpoint accepts the shared `GOLEK_API_TOKEN`
(admin) as well as an analyst/user token.

`next_run_at` is advanced **before** the run executes, so a slow or failed run
is not started twice by overlapping ticks or by a restart. Missed slots are not
replayed in a burst; the next slot is computed from the current time.

### Run lifecycle and history

Each run creates a normal hunt session and a `hunt_runs` row:

| Run status | When | Session status |
| --- | --- | --- |
| `completed` | All queries succeeded, or the playbook has no Elastic query | `completed` when Elasticsearch queries ran; `running` when the session is left for manual step execution |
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

Other platforms (`Sigma`, `KQL`, `Splunk`, `EQL`, `Wazuh`, …) are ignored by the
automated runner and remain manual steps. If a playbook has no Elastic query,
a run still creates the session (for the analyst) and completes with
`"No Elasticsearch queries in the playbook; the session was created for manual
execution."`

For example, the seeded playbook `gt-lat-001-admin-share` contains an `Elastic`
query and can be scheduled as-is.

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
  the maximum query count can hold the tick lock for up to roughly
  `10 × 10` seconds of upstream time; tune the timeout and query count if the
  reverse proxy in front of the API has a shorter timeout.
- The in-process worker assumes a single API process (the Compose default). With
  several API replicas, keep `GOLEK_SCHEDULER_ENABLED=false` and let one
  external cron call `/schedules/tick`; the database does not coordinate ticks
  across processes.
- Evidence notes are text clipped to fit the evidence API limits. The full
  source document remains in Elasticsearch; the note keeps the document
  reference and a large excerpt.

The adapter is unit-tested against a real loopback HTTP server that mimics
`_search`, including timeout, redirect, oversize-response and HTTP-error paths
(`backend/tests/test_elastic.py` and `backend/tests/fake_elastic.py`).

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
