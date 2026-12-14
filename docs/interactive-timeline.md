# M9: Interactive Incident Timeline

M9 brings existing event, detection, analysis, response and compliance evidence
into a five-stage walkthrough inside the dashboard's incident dialog. It adds
an authenticated aggregation API, dynamic descriptions, real code excerpts and
the M8 mapping layer. The existing standalone pages and detailed action controls
remain available.

This guide documents the implemented system. The original demo's exact five
labels/order remain unconfirmed; see the [design reference](m9-design.md).
The stages are presentation views, not mandatory execution gates or a durable
progress tracker. Opening them does not launch attacks, generate analysis,
approve proposals or execute responses.

## Open and navigate the timeline

1. Sign in to the dashboard and open **Overview** or **Incidents**.
2. Select an incident. Its existing detailed investigation starts loading.
3. Select a stage and choose **Description**, **Evidence** or **Code**.
4. Use **M8 mapping** to open compliance context beside the selected content.
5. Refresh explicitly when current evidence or source code is needed.

Arrow keys wrap through either tab group; Home/End select its first/last tab.
Tab moves into the content panel. The M8 disclosure uses native Enter/Space
activation. Close remains visible while scrolling a long dialog, including on
mobile. Escape closes the dialog.

| Stage | What it shows | Source and interpretation |
| --- | --- | --- |
| **1. Live events** | Matching events in the bounded live window and a separate persisted evidence timeline. | M3 events, joined by exact `event_id` membership in `correlated_event_ids`. Missing old events in the live window do not establish a detection gap. |
| **2. Incident** | Summary, severity, correlation pattern/window, creation time, event IDs, MITRE techniques and detection confidence. | The required persisted M3 incident, enriched by dashboard mapping models. Confidence describes the detector's result. |
| **3. Analysis** | Stored explanation, model confidence, recommendation and recorded follow-ups. | Optional Copilot records. `not_recorded`, `skipped`, `failed` and `analyzed` remain distinct. Reading them does not invoke a provider. |
| **4. Response review** | Pending controller proposals and the latest incident-filtered audit page. | Host-local controller bridge and read-only SQLite audit reader. Pending work, approval, execution attempts and verified outcomes are different evidence. |
| **5. Compliance** | Incident CSF/ISO relationships and optional saved-report coverage. | M8's local mapping table plus the separate Gap Detector report service. Coverage is exercise-wide mapped detection evidence, not an incident compliance score. |

The live window contains up to 500 recent events. Persisted incident evidence
can remain available after its events leave that window. The walkthrough does
not infer a missing detection from the first page of an incident search.

## Description, Evidence and Code

**Description** is the default for a newly selected incident. Its prose is
assembled from the current aggregation response: event counts and sources,
incident fields, recorded analysis status/reasoning, proposal/audit records and
mapping/report fields. It preserves missing-source states, Unclassified
techniques and null coverage. It adds no substitute evidence or generated
incident narrative. Model confidence stays separate from detection confidence.

**Evidence** shows source records, identities, observation times and selected
event details. Source text is inserted as literal text. Raw event messages and
tool-output tails are omitted. Recorded analysis, notes and recommendations
retain their line breaks in both views.

**Code** reads actual implementation excerpts independently from incident
evidence. Each identifies its repository-relative path, qualified symbol,
inclusive line range and SHA-256 hash of the complete source file. Symbols and
decorators are located using AST positions, so line numbers follow source edits.

| Stage | Fixed Code reference |
| --- | --- |
| Live events | `detection-engine/app/routers/events.py` → `ingest_event` |
| Incident | `detection-engine/app/correlation.py` → `correlate` |
| Analysis | `ai-copilot/api.py` → `create_app.analysis` |
| Response review | `response-controller/dashboard_review.py` → `handle` |
| Compliance | `dashboard/bantis_dashboard/detection.py` → `Incident.nist_csf_controls`; `gap-detector/gap_detector/compliance.py` → `compliance_coverage` |

The source API accepts only these five stage keys. It reads at most 128,000
bytes per fixed file and returns at most 80 lines per excerpt, with explicit
truncation metadata. It rejects symlinked/non-regular files and reports missing,
invalid or missing-symbol source as unavailable. It does not import or execute
the displayed modules, accept browser-supplied filenames or render source as HTML.

Excerpts reference the dashboard server's checkout. They are not an execution
trace or proof of the version deployed by another service. A packaged dashboard
without those files reports their absence. For example, compare a displayed
file hash from the repository root with:

```bash
sha256sum detection-engine/app/routers/events.py
```

## M8 mapping layer

**M8 mapping** opens a collapsible layer on every stage without replacing the
selected content tab. It identifies the current stage and incident, and displays
CSF relationships, outcome summaries, rationales, scope/limitations and
Unclassified techniques. Optional ISO references start collapsed. The layer
and Compliance → Evidence share one renderer and the same aggregation data.

These relationships follow the incident's MITRE techniques across all stages;
they do not assign additional controls to the presentation stage itself.
Saved-report coverage is shown separately with its own observation time and
availability. A missing percentage remains unavailable; a real `0%` remains
zero. Neither mapping nor report coverage establishes control effectiveness or
organizational certification. See the [full mapping](compliance-mapping.md) and
[optional ISO overlay](iso27001-overlay.md).

The layer remains open across stage switches and preserves an expanded ISO
disclosure while switching stages. Opening it from Code can load the first
aggregation response without refetching source excerpts. **Refresh M8 mapping**
updates incident evidence and its own notice while leaving Code selected.

## Loading, freshness and timeline behavior

Opening an incident starts the existing detailed investigation reads. The first
walkthrough Description/Evidence selection or M8 opening loads one aggregation
response. Those views reuse it across stages. Code loads each stage on demand
and caches its excerpts for the open incident.

| Control | Read performed |
| --- | --- |
| **Refresh stages** | Reload the selected incident's aggregation. |
| **Refresh code** | Reread the selected stage's fixed source excerpts. |
| **Refresh M8 mapping** | Reload aggregation data, including mappings/report coverage; keep source-code cache separate. |
| Existing analysis/proposal refresh controls | Refresh their existing detailed panels independently of the walkthrough snapshot. |

Live WebSocket updates do not continually refresh the saved walkthrough
snapshot. A failed refresh retains loaded data with a visible stale warning.
Report `observed_at`, live `last_success_at`, event timestamps, analysis record
times and source-read times describe different observations; keep them distinct.
Aggregation is a group of independent reads, not an atomic cross-service snapshot.

Event timelines sort by normalized UTC event timestamp and then event ID.
They retain fractional seconds, including microseconds, so events in the same
second remain distinguishable. Equal-time records retain deterministic ID order.
Naive stored timestamps follow the existing M3 SQLite convention of UTC.

Changing incident, closing the dialog or signing out invalidates pending reads
and clears private walkthrough/M8/source caches. Old replies cannot overwrite
the next selection. A queued Close event is ignored if the dialog has already
reopened, preventing the next incident from becoming stuck at Loading.

## Architecture and APIs

```mermaid
flowchart TB
    UI["Incident dialog: five stages, three tabs, M8 layer"] -->|"session cookie"| D["Dashboard API"]
    D --> A["Incident aggregation"]
    A --> M3["M3: incident and evidence APIs"]
    A --> Live["Shared bounded live snapshot"]
    A --> AI["Optional Copilot records API"]
    A --> Review["Host-local controller review bridge"]
    A --> Audit["Read-only controller audit journal"]
    A --> Map["Local M8 CSF/ISO mapping"]
    A --> Gap["Optional Gap Detector saved-report API"]
    D --> Code["Fixed source catalog and AST excerpts"]
    Code --> Files["Local checkout files"]
```

| API | Purpose |
| --- | --- |
| `GET /api/incidents/{incident_id}/walkthrough` | Authenticated five-stage evidence aggregation. |
| `GET /api/walkthrough/code/{stage}` | Authenticated source excerpts; stage is `events`, `incident`, `analysis`, `response` or `compliance`. |
| `GET /api/incidents` | Filtered/paginated incident selection. |
| `GET /api/incidents/{incident_id}` | Existing incident projection and M8 enrichment. |
| `GET /api/incidents/{incident_id}/events` | Existing persisted evidence timeline. |
| `GET /api/live-feed`; `WS /ws/events` | Bounded event snapshot and live-feed updates. |
| `GET /api/status`; `WS /ws` | M3 availability and incident totals, not a five-stage progress stream. |
| `GET /api/incidents/{incident_id}/analysis`; `GET /api/incidents/{incident_id}/questions` | Recorded Copilot context. |
| `GET /api/incidents/{incident_id}/proposals`; `GET /api/audit-log` | Pending response proposals and filterable audit evidence. |

The aggregation envelope has `schema_version: 1`, `incident_id`, UTC
`observed_at` and `stages`. The stage keys are `events` (`live`, `evidence`),
`incident`, `analysis` (`record`, `questions`), `response` (`proposals`, `audit`)
and `compliance` (`mapping`, `coverage`). Each source has `source`, `status`,
`observed_at`, `data` and `error`. Availability values are `available`,
`unconfigured`, `unavailable` and retained live-data `stale`; an empty available
list is a valid result.

The required incident is fetched first. A missing incident returns 404, while
unavailable/invalid M3 records retain 503/502 errors. Optional evidence, analysis,
questions, proposals, audit and report reads then run concurrently. Optional
failures remain per-source results under HTTP 200; they do not hide the incident.
Missing event IDs are explicit, and unrelated evidence is rejected in aggregation.

Existing HTTP reads have three-second timeouts and two-million-byte response
limits. The aggregation's pending-review subprocess uses a three-second timeout;
audit and controller reads run in worker threads. The audit preview is its latest
20 matching entries; use Audit log with `incident_id`, `offset` and
`through_sequence` for stable pagination. The detailed
[API contract](m9-aggregation-api.md) is the reference for payloads and boundaries.

## Authentication and explicit actions

The walkthrough and Code APIs reuse the dashboard session and return
`Cache-Control: no-store`. Session expiry/sign-out clears private panels.
WebSockets enforce session/origin checks. The browser cannot choose upstream
service URLs or source filenames; credentials stay in host configuration.

The existing detailed controls below the walkthrough are separate explicit
actions: `POST /api/incidents/{incident_id}/questions` uses the `ai_requests`
capability, and `POST /api/incidents/{incident_id}/review` uses
`response_decisions` plus separate controller authentication and proposal-hash
checks. Both retain their origin checks. Navigation never submits them.
Approval can execute an action in live mode; model recommendations and pending
Gap Detector rule drafts are not executable controller proposals.

## Run locally

### Managed administrator setup

Use the main [quick start](../README.md#quick-start) for administrator creation,
encrypted configuration and **Setup → Start Services**. It requires Docker
Engine/Compose and a private dashboard state directory. Range services require
their existing credentials; `DASHBOARD_ORCHESTRATION_RANGE=false` omits Range.
Choose optional provider/Telegram settings explicitly in the setup flow.
Managed orchestration starts the selected platform services; it does not start
the Gap Detector report API.

### Core manual development setup

The dashboard and Detection Engine are separate processes. Starting only the
dashboard serves the UI while its event/incident source remains unavailable.
Use two terminals inside the checkout. Stop an existing process on a port before
starting its replacement.

Terminal 1: install and run M3 with local SQLite and scheduled correlation:

```bash
cd "$(git rev-parse --show-toplevel)"
python3 -m venv range/.venv
range/.venv/bin/python -m pip install -r detection-engine/requirements.txt
cd detection-engine
DATABASE_URL=sqlite:///./detection.db CORRELATION_INTERVAL_SECONDS=10 ../range/.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Terminal 2: install and start a token-only dashboard session:

```bash
cd "$(git rev-parse --show-toplevel)"
python3 -m venv dashboard/.venv
dashboard/.venv/bin/python -m pip install -r dashboard/requirements.txt
export DASHBOARD_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export DASHBOARD_ORIGIN=http://127.0.0.1:8200
export DETECTION_ENGINE_URL=http://127.0.0.1:8000
printf 'Dashboard access token: %s\n' "$DASHBOARD_TOKEN"
DASHBOARD_STATE_DIR="" DASHBOARD_ORCHESTRATION_ENABLED=false dashboard/.venv/bin/python -m uvicorn bantis_dashboard.main:create_app --factory --app-dir dashboard --host 127.0.0.1 --port 8200 --workers 1
```

These commands select token-only mode for that process. Existing administrator
deployments should retain their configured startup environment. Open
`http://127.0.0.1:8200` and enter the printed token; keep it private. Use the
exact configured origin, including hostname and port.

Verify M3 independently:

```bash
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/incidents
```

A healthy empty database displays no incidents. Event producers must forward
telemetry to M3 and correlation must produce records before the walkthrough can
be opened. See [M2 forwarding](../attack-sim/README.md#detection-engine-forwarding)
and [M3 operation](../detection-engine/README.md). Browser tests use disposable
services and do not populate the running dashboard. Archive replay likewise
reads stored records only inside its test environment.

### Optional sources

Set host environment values before starting/restarting the dashboard:

| Setting | Meaning |
| --- | --- |
| `COPILOT_API_URL` | Copilot API base, default `http://127.0.0.1:8100`; follow the [Copilot guide](../ai-copilot/README.md) to run it. |
| `COPILOT_API_TOKEN` | Required service token for manual Copilot reads. Managed orchestration supplies its encrypted token automatically. |
| `DASHBOARD_RESPONSE_ENABLED` | Default `false`; enables the host-local review bridge when `true`. Keep controller configuration/policy explicit. |
| `DASHBOARD_AUDIT_PATH` | Path to the existing controller `reviews.sqlite3` journal; the dashboard reads it without creating a replacement. See the [controller guide](../response-controller/README.md). |
| `GAP_DETECTOR_API_URL` | Optional report API base, for example `http://127.0.0.1:8300`; absent means report coverage is unconfigured. |
| `DASHBOARD_POLL_SECONDS` | Shared live/status polling interval, default 5 seconds. It does not automatically refresh a walkthrough snapshot. |

To serve an existing M7 queue and saved gap report, replace the two example paths
and run in another terminal from the repository root:

```bash
PYTHONPATH=gap-detector range/.venv/bin/python -m gap_detector.api --queue /absolute/path/review.sqlite3 --report /absolute/path/gap-report.json --port 8300
```

Configure `GAP_DETECTOR_API_URL=http://127.0.0.1:8300` for the dashboard process.
Use the explicit 8300 port to avoid the dashboard's 8200 port. This reads the
saved report; it does not run a new exercise or refresh its evidence.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Detection Engine/event source unavailable | Check M3 `/health` and `DETECTION_ENGINE_URL`; confirm its process is running on the configured port. A live dashboard WebSocket alone does not establish M3 health. |
| M3 is healthy but no incidents appear | Inspect ingested events, producer forwarding, filters and scheduled correlation. The default scheduler runs every 10 seconds; some rules deliberately wait for settling/partner windows. |
| Audit journal not configured/unavailable | Set the existing journal's path, check ownership/read permissions and restart the dashboard. An empty pending proposal queue does not imply successful execution. |
| Overview controller card says Not connected | This card is a placeholder for unavailable execution/stop-state integration. Inspect the Response review proposal and audit sources for actual recorded evidence. |
| Analysis is unconfigured/not recorded | Check Copilot configuration separately. `not_recorded` cannot distinguish pending work, deferral and outage. Detection/evidence remains usable without a provider. |
| Coverage unavailable or null | Check report API availability and its saved report. Null/incomplete mapping is different from 0%; incident mappings remain separate. |
| Code unavailable | Check that the fixed source files/symbols exist in the dashboard checkout. Use Refresh code after source edits. |
| Data differs between views | Compare observation times and refresh the intended panel. Detailed tools, aggregation, source cache and the saved report have independent freshness. |

## Verification and limits

From the repository root, install the existing
[dashboard test dependencies](../dashboard/README.md#verify). The separate
browser environment follows the dashboard guide's Playwright 1.61.0 version:

```bash
range/.venv/bin/python -m pip install -r dashboard/requirements.txt -r dashboard/tests/requirements.txt
python3 -m venv /tmp/bantis-m9-browser
/tmp/bantis-m9-browser/bin/python -m pip install playwright==1.61.0
/tmp/bantis-m9-browser/bin/python -m playwright install chromium
```

Then run:

```bash
range/.venv/bin/python -m pytest dashboard/tests/test_dashboard.py dashboard/tests/test_walkthrough.py dashboard/tests/test_source_code.py dashboard/tests/test_archived_timelines.py -q
node --check dashboard/bantis_dashboard/static/app.js
node --check dashboard/bantis_dashboard/static/walkthrough.js
/tmp/bantis-m9-browser/bin/python dashboard/scripts/browser_smoke.py --python "$PWD/range/.venv/bin/python" --screenshots /tmp/bantis-m9-preview
/tmp/bantis-m9-browser/bin/python dashboard/scripts/browser_smoke.py --python "$PWD/range/.venv/bin/python" --admin-setup
```

The API/browser checks cover authentication, exact-ID joins, timestamp precision
and ordering, redaction, partial/unavailable evidence, optional-service states,
code provenance/path restrictions, source failures, M8 disclosure, null/0%
coverage, keyboard/mobile behavior, stale refresh, delayed replies, rapid
close/reopen and sign-out cleanup. Fixtures isolate providers and controller
actions from production services.

The [timeline validation record](m9-timeline-validation.md) documents the prior
94-test targeted API run and browser replays of three retained lab incidents
with five events, plus one persisted local smoke-test incident. It distinguishes
unaltered records from synthetic regression variants. It does not establish
validation against an operational incident archive, historical provider output
or real response execution. Another archive can be checked with
`--incident-archive /absolute/path/archive.json` in the documented export format.

M9 has no standalone timeline page, attack-launch API, persistent five-stage
lifecycle or shared success/compliance score. Demo-reference reconciliation and
operational-archive validation remain open. The [M7 loop](purple-team-loop.md)
and [M8 closure](m8-closure.md) retain their separate responsibilities.

## Implementation map

| Area | Files |
| --- | --- |
| Session-protected APIs and app lifecycle | [main.py](../dashboard/bantis_dashboard/main.py) |
| Independent evidence aggregation | [walkthrough.py](../dashboard/bantis_dashboard/walkthrough.py) |
| Incident/evidence validation and M8 enrichment | [detection.py](../dashboard/bantis_dashboard/detection.py) |
| Live snapshot, Copilot and report adapters | [live_feed.py](../dashboard/bantis_dashboard/live_feed.py), [copilot.py](../dashboard/bantis_dashboard/copilot.py), [coverage.py](../dashboard/bantis_dashboard/coverage.py) |
| Review and audit reads | [response.py](../dashboard/bantis_dashboard/response.py), [audit.py](../dashboard/bantis_dashboard/audit.py) |
| Fixed source references | [source_code.py](../dashboard/bantis_dashboard/source_code.py) |
| Tabs, narratives, Code/M8 state and refresh | [walkthrough.js](../dashboard/bantis_dashboard/static/walkthrough.js) |
| Incident selection, timeline precision and close handling | [app.js](../dashboard/bantis_dashboard/static/app.js) |
| Accessible structure and responsive layout | [index.html](../dashboard/bantis_dashboard/static/index.html), [styles.css](../dashboard/bantis_dashboard/static/styles.css) |
| Browser and archive replay | [browser_smoke.py](../dashboard/scripts/browser_smoke.py) |

For original decisions, detailed payload contracts and retained validation
evidence, continue with [M9 design](m9-design.md),
[aggregation/source API](m9-aggregation-api.md) and
[timeline validation](m9-timeline-validation.md).