# M9 Design: Five-Stage Evidence Walkthrough

For the implemented system and operator workflow, use the
[M9 interactive timeline guide](interactive-timeline.md).

## Status and demo reference

The read-only aggregation API and an initial five-stage section in the incident
dialog are implemented. See the [aggregation API contract and UI guide](m9-aggregation-api.md).
The exact demo reproduction remains unconfirmed.
The referenced demo and its exact five labels/order are not available in the
repository. The sequence below is a **provisional interpretation** of the
existing product flow, not a claim to reproduce the demo exactly. Replace its
labels/order when the operator supplies the five stage names or reference.

Provisional sequence: **Live events → Incidents → Analysis → Response review →
Compliance coverage**. The implementation inventory below is useful independently
of that naming decision. The earlier [dashboard design](wizard-dashboard-design.md)
also records that the agreed presentation references are absent.

## Objective and boundaries

Present one coherent walkthrough using existing backend contracts and the M8
mapping layer. Reuse the current dashboard session, incident selection, evidence
rendering and optional-service boundaries. Preserve the existing standalone
pages; the initial five-stage section presents their data in the incident dialog.
It does not add attacks, correlation rules, response authority or a new scoring
system. M8 remains described by its [closure handoff](m8-closure.md).

```mermaid
flowchart LR
    A["1 Live events"] -->|"exact event IDs"| B["2 Incidents"]
    B -->|"incident_id"| C["3 Analysis: optional"]
    B -->|"incident_id"| D["4 Response review: optional"]
    B -->|"incident mappings"| E["5 Compliance context"]
    F["Gap Detector: saved report coverage"] --> E
    D --> G["Filtered audit evidence"]
```

These are five presentation stages, not five mandatory execution gates.
Analysis and response may be disabled independently. Compliance mapping is
available from the incident even when those optional services are absent.

## Stage-to-API source table

Paths beginning `/api/` and `/ws` below belong to the dashboard, normally on
loopback port 8200. The separate Gap Detector API can use port 8300, as in its
existing guide. Never confuse these services' authentication or freshness.

| Stage and operator question | Existing data API | Source and useful fields | Display meaning and limits |
| --- | --- | --- | --- |
| 1. Live events: what arrived? | `GET /api/live-feed`; `WS /ws/events` | Dashboard's bounded snapshot of M3 `GET /events`: `items[].event_id`, `timestamp`, `received_at`, `source`, `event_type`, selected `details`; snapshot `sequence`, `status`, `observed_at`, `last_success_at`, `gap_possible` | Show arrivals and a selected event. This is a 500-event window, not complete producer history or proof that an attack succeeded. An absent old event is not proof it never arrived. |
| 2. Incidents: what was detected? | `GET /api/incidents`; `GET /api/incidents/{incident_id}`; `GET /api/incidents/{incident_id}/events` | M3 persisted incident queries through the dashboard projection: `incident_id`, `pattern`, `severity`, `confidence`, `created_at`, `correlated_event_ids`, `mitre_techniques`, selected evidence | Link only by exact event membership. Preserve detection confidence as detection confidence. Show an incident/evidence mismatch or unavailable API explicitly. |
| 3. Analysis: what recorded explanation exists? | `GET /api/incidents/{incident_id}/analysis`; `GET /api/incidents/{incident_id}/questions` | Copilot records through the server-side client: `status`, `record_id`, `recorded_at`, `model`, `analysis.reasoning`, `analysis.confidence`, `analysis.proposed_action`, `can_ask`; follow-up IDs and timestamps | Render `not_recorded`, `skipped`, `failed` and `analyzed` distinctly. Model confidence is separate from detection confidence. Recommendations are review context. Loading a stage does not generate a question or invoke a provider. |
| 4. Response review: what decision/effect is evidenced? | `GET /api/incidents/{incident_id}/proposals`; `GET /api/audit-log?incident_id={incident_id}` | Host-local controller bridge and audit reader: proposal `items` with action identity and current proposal hash; audit `items[].action_id`, `incident_id`, `event`, `status`, `attempt_id`, `at`, plus page `through_sequence`, `integrity`, `observed_at` | Separate pending proposal, recorded decision, execution attempt and verified outcome. An empty pending list is not proof of execution or success. The GET does not create proposals; any controller sync remains the existing separate operator workflow. |
| 5. Compliance context: which relationships and report evidence apply? | `GET /api/incidents/{incident_id}` plus separate Gap Detector `GET /coverage/compliance`; optional `GET /rules/suggestions/pending` | Incident `nist_csf_controls`, `unmapped_mitre_techniques`, `iso27001_controls`; report `basis`, `observed_at`, `mapping_complete`, `covered_controls`, `total_controls`, `coverage_percentage`, `controls[].detected_event_ids`, state counts; pending rule drafts are separate records | Show per-incident mappings separately from report-wide mapped detection coverage. Retain Unclassified/null states and collapsed optional ISO references. No organizational compliance or certification claim. Rule suggestions are not controller action proposals. |

## Data ownership and service boundaries

The dashboard is the browser-facing entry point. Its routes project existing
service data; they do not make every stage part of one live transaction.

| Stage | Data path and owner | Freshness and dependency |
| --- | --- | --- |
| 1. Live events | M3 event API → dashboard live-feed poller → snapshot/WebSocket → browser | Bounded polling window. Use snapshot observation and last-success times; a WebSocket connection alone does not prove M3 is available. |
| 2. Incidents | M3 incident and evidence APIs → dashboard Detection client → browser | Persisted detection records fetched on demand. CSF/ISO fields are added by the dashboard from the local mapping table, not returned by M3 as compliance verdicts. |
| 3. Analysis | Copilot recorded decisions/follow-ups → Copilot incident APIs → dashboard Copilot client → browser | Recorded analysis may predate the current incident view. Keep its record timestamp; reading analysis does not regenerate it. This service is optional. |
| 4. Response review | Controller `reviews.sqlite3` → host-local review bridge → dashboard proposals route; configured SQLite audit journal → read-only dashboard AuditReader → audit route | Two separate reads, not an atomic response snapshot. Refresh both after a decision and retain action/attempt identifiers. The controller bridge is a subprocess boundary, not an additional HTTP API. |
| 5. Compliance context | Local `docs/data/mitre-nist-csf.json` → incident projection; saved Gap Detector report + mapping table → separate coverage API → dashboard aggregation | Static relationships and report-wide observations have different scopes. The coverage API recomputes from the saved report; it does not query fresh M3 evidence. The adapter is optional and configured server-side. |

Stage 5's optional rule queue has a separate owner: the Gap Detector
`ReviewQueue` SQLite store supplies `/rules/suggestions/pending`. Its records
must not be mixed with the controller's response proposals in stage 4.

Before implementing the walkthrough, check each configured dependency
independently: M3, optional Copilot, controller review store, audit journal and
optional Gap Detector report service. Report which source is unavailable;
availability of one source must not be used as a health check for the others.

## Source implementation references

| Boundary | Existing implementation |
| --- | --- |
| Authenticated routes, origin checks and WebSocket session checks | [Dashboard application](../dashboard/bantis_dashboard/main.py) |
| Incident/evidence projection, CSF validation and optional ISO lookup | [Detection client/models](../dashboard/bantis_dashboard/detection.py) |
| Bounded live window and gap indication | [Live feed](../dashboard/bantis_dashboard/live_feed.py) |
| Analysis and question contracts, bounded upstream reads | [Copilot client/models](../dashboard/bantis_dashboard/copilot.py) |
| Proposal reads and explicit review bridge | [Dashboard response client](../dashboard/bantis_dashboard/response.py), [controller bridge](../response-controller/dashboard_review.py) |
| Audit filters and stable sequence boundary | [Audit reader/models](../dashboard/bantis_dashboard/audit.py) |
| Saved-report coverage and pending-rule routes | [Gap Detector API](../gap-detector/gap_detector/api.py), [coverage calculation](../gap-detector/gap_detector/compliance.py) |
| Five-stage read aggregation and optional coverage adapter | [Walkthrough aggregation](../dashboard/bantis_dashboard/walkthrough.py), [coverage client](../dashboard/bantis_dashboard/coverage.py) |
| Fixed stage-to-code references and bounded AST excerpts | [Source catalog and extraction](../dashboard/bantis_dashboard/source_code.py) |

`GET /api/status` and `WS /ws` provide existing Detection Engine availability
and incident-total snapshots. They are supporting health data, not an aggregate
status for all five stages and not a per-incident transition stream.

## Identifiers, selection and refresh

Use `event_id` to relate stage 1 to incident `correlated_event_ids`. The incident
list supports `severity`, `pattern`, `since`, `limit` and `offset`, but has no
event-ID filter or complete event-to-incident lookup endpoint. A lookup across
all history must page explicitly or be separately designed; a miss on the first
page must not be presented as an established detection gap. The producer-history
comparison remains the [M7 loop's responsibility](purple-team-loop.md).

After incident selection, use `incident_id` for analysis, evidence and controller
queries. Use `action_id` and audit `attempt_id` to distinguish decisions and
attempts. Follow `through_sequence` when paging an audit snapshot. Do not join
records merely by summaries, temporal proximity, technique or scenario name.

Report coverage is a saved exercise summary. Its `observed_at` can differ from
the dashboard's latest observation; displaying it does not run comparison or
refresh the source report. A positive intersection between incident event IDs
and a control's `detected_event_ids` can identify supporting report evidence.
An empty intersection cannot establish that the incident was absent from the
report: other run states expose counts rather than all event IDs in this API.
Show that limitation instead of inventing per-incident coverage status.

Selection changes cancel or invalidate pending detail requests. A late reply
for incident A must never overwrite incident B's panels. Deduplicate repeated
event IDs and mapping relationships. Render upstream text as text, preserving
the current rendering boundaries. Keep service observation time and source
event/record time distinct.

## Read-only walkthrough and explicit actions

Default walkthrough navigation uses GETs and existing WebSocket subscriptions.
It does not run an attack, enable a provider, approve a rule or execute a response.

| Explicit action already available | Existing API and conditions |
| --- | --- |
| Ask an analysis follow-up | `POST /api/incidents/{incident_id}/questions`; current session, same-origin check, `ai_requests` permission and usable recorded analysis; body contains `question`. |
| Approve, modify or dismiss a controller proposal | `POST /api/incidents/{incident_id}/review`; session/origin checks, `response_decisions` permission and separate controller authentication; body uses `operation`, `action_id`, current `proposal_hash`, `secret`, optional `reason` and `params` per the existing contract. |

A stage becoming visible must never submit these requests automatically. On an
uncertain review delivery, refresh proposals and audit evidence before any retry;
do not replay a mutation on WebSocket reconnect. Preserve existing controller
policy and approval semantics. A model recommendation is not an executable
controller proposal. Rule approval still belongs to the Gap Detector's existing
review CLI, not the response-review API.

## Integration gaps to account for in M9

1. **Demo labels/order are unconfirmed.** Keep the proposed five names provisional;
   reconcile them with the actual reference before freezing navigation.
2. **The initial UI lives inside the incident dialog.** It reads
   `GET /api/incidents/{incident_id}/walkthrough` on stage selection and retains
   existing detailed tools below. A dedicated page is outside the current scope.
3. **Report coverage requires optional configuration.** The aggregation uses
   `GAP_DETECTOR_API_URL` for its bounded server-side read adapter. Without it,
   incident mappings remain available and report coverage is `unconfigured`.
   Keep the unauthenticated Gap Detector service local; the browser uses the
   authenticated dashboard endpoint.
4. **No scenario-run API or durable stage lifecycle exists.** The walkthrough is
   evidence navigation, not an attack launcher or an inferred progress meter.
5. **Optional backends may be absent.** Analysis, response, audit and report coverage
   must fail independently without hiding incident evidence.

## State and error requirements

Each stage needs its own `loading`, `available`, `empty`, `unconfigured`,
`unavailable` or `stale` presentation where applicable. These are proposed UI
states, not new backend enums. Preserve the backend's actual status/record
state underneath them. Retained data must stay visibly stale after a failure.

An empty event/incident list is a valid empty result; 401 requires sign-in and
clearing private panels, 403 indicates permission/authorization failure, 404
means the selected record is unavailable, and 503 is not a zero count. A missing
mapping remains Unclassified. Incomplete mapping coverage is `null`, not 0%.
Disabled optional services do not turn the other stages red or imply pipeline
failure. Do not show a single success percentage for the whole walkthrough.

## Implementation slices and acceptance

The following slices describe the original M9 scope. See the
[current maintenance status](maintenance-mode.md) for support expectations.

| Slice | Deliverable | Verification |
| --- | --- | --- |
| Reference reconciliation | Record the demo's actual five labels/order and resolve differences from this provisional sequence. | Operator-provided reference is linked; no fabricated review decision. |
| Read-only shell (implemented) | Five clickable, keyboard-accessible stages inside the incident dialog, using one aggregation read and explicit refresh. | Desktop/mobile browser smoke checks, independent states, stale refresh and late-response protection; no stage-triggered mutations. |
| Read aggregation and coverage adapter (implemented) | Authenticated five-stage read endpoint with optional server-side report integration. | Session enforcement, bounded reads, independent source failures, null handling and preserved report scope; see the API contract and tests. |
| Interaction reuse and final checks | Reuse follow-up/review controls only when explicitly chosen; retain audit context. | API contract tests and desktop/mobile browser checks against disposable services. |

Acceptance cases must include a known incident with evidence, duplicate and
unknown techniques, no AI configuration, no response configuration, an empty
pending queue with existing audit history, stale or unavailable coverage, changed
selection during a slow response, sign-out, and mobile overflow. Exercise a
successful explicit review separately from read-only navigation; never infer
execution from approval alone.

Documentation checks can verify this design's route strings and links. They
do not replace browser checks of the initial UI. Existing feature tests
remain in the [dashboard guide](../dashboard/README.md#verify) and
[M8 validation record](m8-validation.md).