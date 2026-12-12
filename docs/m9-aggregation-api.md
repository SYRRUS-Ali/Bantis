# M9 Incident Aggregation API

`GET /api/incidents/{incident_id}/walkthrough` returns the five M9 evidence
stages in one authenticated, read-only dashboard response. It reuses the current
session cookie and returns `Cache-Control: no-store`. The [design](m9-design.md)
retains provisional demo labels; this API implements data composition, not a
new page or a durable stage lifecycle.

## Response contract

The envelope contains `schema_version: 1`, `incident_id`, UTC `observed_at` and
`stages`. Each source result contains `source`, `status`, UTC `observed_at`,
`data` and `error`. On a source failure, `data` is null and `error` contains
the sanitized `status_code` and `detail`. Other results remain available.

| Stage key | Source results | Data and scope |
| --- | --- | --- |
| `events` | `live`, `evidence` | Live-window snapshot filtered by exact correlated event IDs; separately fetched, allowlisted incident evidence. Both expose `missing_event_ids`; the live snapshot retains its sequence, source status, observation times and gap indication. Evidence is sorted by timestamp/event ID. |
| `incident` | A single source result | The existing incident projection, including computed CSF/ISO relationships. This is the required record. |
| `analysis` | `record`, `questions` | Existing recorded analysis and follow-up history. Preserve `not_recorded`, `skipped`, `failed`, `analyzed` and `can_ask` inside the record rather than interpreting them as execution progress. |
| `response` | `proposals`, `audit` | Pending controller proposals and the latest filtered audit page (20 entries, offset 0). Audit totals, sequence boundary and integrity metadata remain available. These are independent reads; approval does not prove execution. |
| `compliance` | `mapping`, `coverage` | Per-incident CSF/ISO mappings and Unclassified techniques; optional saved-report coverage with its original observation time, basis, counts and limitation. Coverage remains report-wide, not a score for this incident. |

Source statuses are `available`, `unconfigured`, `unavailable` and, for retained
live-window data, `stale`. An empty list is available data, not an outage.
An absent event in the bounded live window is not an established detection gap.
The live snapshot's `total` and `limit` describe the upstream window; its
filtered `items` contain only this incident's matching events.
Report timestamps may differ from the aggregation timestamp; reading does not
refresh the saved report or certify its recency. Incomplete coverage retains a
null percentage from the coverage service. Missing technique mappings retain
the existing Unclassified representation.

Example source result for an optional service with no configuration:

```json
{
  "source": "gap-detector.saved-report",
  "status": "unconfigured",
  "observed_at": "2026-12-13T09:00:00+00:00",
  "data": null,
  "error": null
}
```

The required incident is fetched first. Missing incidents return HTTP 404;
unavailable/invalid M3 records retain their 503/502 errors. A mismatched incident
identity is rejected with 502. Without a session the endpoint returns 401.
Once the incident is available, evidence, analysis, questions, proposals, audit
and coverage are read concurrently. Optional failures return HTTP 200 with
per-source failure results. Evidence containing unrelated event IDs is rejected
for that source rather than exposed.

HTTP clients use the existing bounded, three-second read timeouts and two-million
byte response limits. Coverage redirects and environment proxies are disabled.
The controller's pending-read subprocess uses a three-second timeout here;
existing explicit review actions retain their original timeout. Audit uses the
existing bounded reader in a worker thread, as does the controller bridge, so
these synchronous reads do not block the event loop.

Navigation never submits questions, approves rules, syncs controller proposals,
runs attacks or executes responses. Existing explicit action APIs are unchanged.
The aggregation is not an atomic snapshot across services and has no shared
success percentage. Continue audit pagination using the existing
`GET /api/audit-log` endpoint with `incident_id`, `offset` and `through_sequence`.

## Configuration and local verification

Run the dashboard using the [existing startup guide](../README.md#quick-start).
No new dependencies are required. Optional sources retain their existing
`COPILOT_API_TOKEN`, `DASHBOARD_RESPONSE_ENABLED` and `DASHBOARD_AUDIT_PATH`
configuration. To include saved-report coverage, start the Gap Detector API on
a separate port using an existing queue and generated report:

```bash
PYTHONPATH=gap-detector range/.venv/bin/python -m gap_detector.api --queue /absolute/path/review.sqlite3 --report /absolute/path/gap-report.json --port 8300
```

Set this before starting the dashboard:

```bash
export GAP_DETECTOR_API_URL=http://127.0.0.1:8300
```

This adapter is configured server-side; the browser cannot choose an upstream
URL. Managed dashboard orchestration does not start the Gap Detector API.
Without this setting, incident mappings still work and report coverage is
`unconfigured`. With a configured but unavailable service or missing report,
coverage is `unavailable`, not zero percent.

After signing in, open the following URL on the same dashboard origin, replacing
the ID with an existing incident:

```text
http://127.0.0.1:8200/api/incidents/INCIDENT_ID/walkthrough
```

The endpoint returns JSON; no new UI page has been added. Verify locally with:

```bash
range/.venv/bin/python -m pytest dashboard/tests/test_walkthrough.py -q
range/.venv/bin/python -m pytest dashboard/tests -q
```

Contract tests cover authentication, exact event membership, evidence redaction,
missing IDs, retained stale data, recorded-analysis states, optional-service
isolation, concurrent reads, malformed/oversized coverage, timeout/redirect
handling, Unclassified mappings and server-side URL configuration. They use
disposable/mock sources and do not call providers or execute responses.