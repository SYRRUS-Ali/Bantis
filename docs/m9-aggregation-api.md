# M9 Incident Aggregation API

`GET /api/incidents/{incident_id}/walkthrough` returns the five M9 evidence
stages in one authenticated, read-only dashboard response. It reuses the current
session cookie and returns `Cache-Control: no-store`. The [design](m9-design.md)
retains provisional demo labels; this API implements data composition, not a
durable stage lifecycle. An initial clickable UI is available in the incident
dialog without adding a new page route.

## Using the five-stage UI

Open Overview or Incidents, then select an incident. Its dialog contains five
tabs: **Live events**, **Incident**, **Analysis**, **Response review** and
**Compliance**. Select any tab to load the aggregation. The other tabs reuse
that response; **Refresh stages** explicitly reloads it. Arrow keys wrap between
tabs; Home and End select the first and last tabs. Tab moves into the panel.

Each stage opens on **Description**, a factual narrative assembled from the
current aggregation response. **Evidence** retains the source records and
existing detail view. **Code** shows real excerpts from the local implementation.
All three content tabs support the same arrow/Home/End keys. Description and
Evidence share the aggregation; Code loads its stage's source separately and
then caches it for the open incident. The selected content
tab is retained while switching stages and resets to Description for a new
incident.

| Stage | Description data |
| --- | --- |
| Live events | Matching live/persisted event counts, source names, event types, missing IDs and last successful live observation. Window absence is not reported as a detection gap. |
| Incident | Recorded summary, incident ID, creation time, severity, correlation pattern/window, event-ID count, detection confidence and MITRE techniques. |
| Analysis | Recorded status, time, note, reasoning, model confidence and recommendation; follow-up count and latest reply time. Missing, skipped and failed analysis remain explicit. |
| Response review | Pending proposal count, controller mode, action identities/types/expiry and the returned audit page's entries, statuses, attempts and sequence boundary. Approval or an empty queue does not imply execution. |
| Compliance | Actual technique-to-CSF relationships/rationales, Unclassified techniques, optional ISO relationship count and saved report coverage/observation time. Null coverage stays unavailable; a valid 0% is shown as 0%. |

Descriptions use the same source availability labels and freshness context as
Evidence. Refresh updates both views; a failed refresh keeps the stale-data
notice. Source text is inserted as text, never interpreted as HTML. Descriptions
do not call a provider, generate substitute evidence or add a lifecycle score.

## M8 mapping layer

Every stage exposes an **M8 mapping** disclosure button. It opens an additional
layer without replacing Description, Evidence or Code. The layer identifies the
current stage and incident and remains open when switching stages. Its mappings
describe the incident's MITRE techniques across the walkthrough; they do not
assign new CSF controls to a presentation stage.

The layer reuses `stages.compliance` from the authenticated aggregation response:
CSF relationships, outcome summaries, rationales, mapping scope/limitations,
Unclassified techniques, collapsed optional ISO references and separately scoped
saved-report coverage. It shares its renderer with Compliance → Evidence;
neither view maintains a second mapping table or calculates another score.

Opening it loads the aggregation only if no response has been loaded yet. This
also works from Code, which otherwise loads source separately. Switching stages
or opening/closing the layer reuses the loaded response. **Refresh M8 mapping**
explicitly reloads the aggregation and updates the evidence-backed views without
refetching source code or changing the selected content tab.

M8 has its own loading/refresh notice. A failed refresh keeps the previous
mapping with a stale warning, including while Code is selected; missing report
configuration does not hide incident mappings. Unclassified/null states and a
valid 0% remain distinct. Coverage is exercise-wide detection evidence, not an
incident score, control-effectiveness assessment or certification claim.

The disclosure supports native Enter/Space keyboard activation. It clears and
closes with the incident dialog, a new incident selection or sign-out. No new
endpoint, configuration, provider call or response action is introduced.

## Code tab and source API

`GET /api/walkthrough/code/{stage}` requires the existing dashboard session and
returns `Cache-Control: no-store`. The only accepted stage values are `events`,
`incident`, `analysis`, `response` and `compliance`. It does not require an M3 or
Copilot connection, read incident records, import source modules or execute code.
The browser cannot supply a filename or symbol.

| Stage | Fixed source reference | What the excerpt explains |
| --- | --- | --- |
| Live events | `detection-engine/app/routers/events.py` → `ingest_event` | Incoming event validation and persistence. |
| Incident | `detection-engine/app/correlation.py` → `correlate` | Correlation priorities and rule fallbacks; not a claim that every branch ran for this incident. |
| Analysis | `ai-copilot/api.py` → `create_app.analysis` | Recorded analysis retrieval and stored-status interpretation. |
| Response review | `response-controller/dashboard_review.py` → `handle` | Pending proposals and explicit authenticated review operations. Displaying the function does not invoke those operations. |
| Compliance | `dashboard/bantis_dashboard/detection.py` → `Incident.nist_csf_controls`; `gap-detector/gap_detector/compliance.py` → `compliance_coverage` | Per-incident CSF projection and separate report-wide mapped detection coverage. |

The response contains `schema_version: 1`, `stage`, UTC `observed_at` and
`snippets`. Each snippet identifies its repository-relative `path`, qualified
`symbol`, `purpose`, `language` and availability `status`. Available snippets
include the actual `code`, one-based inclusive `start_line`/`end_line`, a
`truncated` flag and `source_sha256` for the complete source file.

The server locates symbols and decorators through Python AST positions rather
than fixed line numbers. Reads are restricted to the fixed catalog, reject
symlinked or non-regular source files and stop at 128,000 bytes per file. Each
excerpt contains at most 80 lines; truncation is labelled instead of fabricating
replacement code. Missing files, invalid source or missing/ambiguous symbols
return an unavailable result for that excerpt; other excerpts remain visible.

Code is rendered as literal text inside `pre`/`code`, preserving its contents
and indentation while wrapping long lines on narrow screens. Code requests are
cancelled/invalidated when stage, content tab, incident or session changes.
Cached excerpts clear on dialog close/sign-out. Failed refreshes retain a visible
stale warning. **Refresh code** rereads the selected stage; switching back to
Description/Evidence restores **Refresh stages** for incident evidence.

These are references from the dashboard server's checkout, not an execution
trace or proof of the revision deployed by another service. A packaged dashboard
without the referenced source files reports their absence. To compare a shown
file hash with your checkout, for example:

```bash
sha256sum detection-engine/app/routers/events.py
```

Each source displays its availability and read time. Source timestamps remain
separate from the saved report's observation time. A failed refresh retains
the previous data with a visible stale notice. Closing the dialog, changing
incident or signing out clears the walkthrough and invalidates pending reads.
An old reply cannot replace the newly selected incident's content.
Event timelines retain source fractional seconds, including microseconds, in
their UTC labels. See the [archive timeline validation](m9-timeline-validation.md)
for the reproduced display fix, retained-record checks and provenance limits.

The existing detailed evidence, analysis conversation and manual response
controls remain below. Stage selection only reads evidence; sending questions
and reviewing proposals still require those explicit controls. The response
stage links to Audit log for filtering and pagination. Optional ISO references
remain collapsed, and compliance displays report-wide scope and Unclassified
mapping states explicitly.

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

The endpoint returns JSON; the incident dialog renders its five-stage view.
Verify locally with:

```bash
range/.venv/bin/python -m pytest dashboard/tests/test_walkthrough.py -q
range/.venv/bin/python -m pytest dashboard/tests/test_source_code.py -q
range/.venv/bin/python -m pytest dashboard/tests -q
node --check dashboard/bantis_dashboard/static/walkthrough.js
python3 dashboard/scripts/browser_smoke.py --python "$PWD/range/.venv/bin/python" --screenshots /tmp/bantis-m9-preview
```

Contract tests cover authentication, exact event membership, evidence redaction,
missing IDs, retained stale data, recorded-analysis states, optional-service
isolation, concurrent reads, malformed/oversized coverage, timeout/redirect
handling, Unclassified mappings and server-side URL configuration. They use
disposable/mock sources and do not call providers or execute responses.
The browser smoke script requires Playwright and its Chromium browser. Its
walkthrough checks cover all five tabs, one-read reuse, keyboard focus, mobile
overflow, text rendering, failed refresh/recovery, late responses and cleanup.
Description checks additionally cover all five narratives, content-tab keyboard
controls, refreshed analysis status/mappings, Unclassified techniques and the
distinction between null coverage and 0%.
Code tests verify exact checkout slices/hashes, shifting symbol positions,
authentication, fixed path selection, bounded/truncated reads, missing sources,
symlink rejection and independent excerpt failures. Browser checks cover all
five source views, caching, refresh/recovery, missing excerpts, safe text
rendering, late replies and narrow-screen overflow.
M8 layer checks cover all five stages, lazy loading from Code, shared-response
reuse, keyboard disclosure, preserved ISO expansion, independent stale notices,
Unclassified mappings, null/0% coverage, safe text rendering and mobile overflow.
Display regression checks also verify that multiline recorded analysis retains
its formatting in both content views and that Close remains visible when a
long incident dialog is scrolled to the bottom at a 320-pixel viewport width.
The script also exercises the existing review controls against disposable
fixtures; it does not use production response services.