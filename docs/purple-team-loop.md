# Purple Team Loop: Architecture and Operator Workflow

This process turns an M2 attack-sim run that produces no M3 Detection Engine
incident into a tracked improvement and a repeatable verification. It defines
an operator workflow. The [Gap Detector](../gap-detector/README.md) automates
comparison of saved producer history with persisted incidents, including
deadlines and late detections. Triage, ticket creation, remediation, and
response authorization remain operator responsibilities.

The [scenario-to-rule suggester](../gap-detector/README.md#scenario-to-rule-suggester)
adds an inactive correlation draft for each scenario with an outstanding gap.
Treat it as a proposal for the repair step: verify telemetry and scheduler
health first, review rule ordering and noise, then approve a supported rule
with evaluated confidence or implement a separate repair and replay.
Generating a draft does not close the gap or enable a detection rule.

Use the [scenario reference](scenarios.md), [event schema](event-schema.md),
[correlation design](correlation-design.md), and current
[Detection Engine guide](../detection-engine/README.md) together. The
[M3 closure](m3-closure.md) is a historical snapshot; scheduled correlation
and the dashboard have since been added.

## Architecture

M7 closes the feedback path from an observed M2 miss to a reviewed M3 rule.
The comparison and drafting path works without a model provider. The
[M7 closure](m7-closure.md) records delivered scope, verification, limitations,
and the proposed release tag.

```mermaid
flowchart TD
    A["M2 attack-sim: result + event ID"] -->|"structured producer history"| H["attack.log"]
    A -->|"HTTP POST /events"| E["M3 event storage"]
    E --> C["Scheduled or explicit batch correlation"]
    C --> I["Persisted incidents + event claims"]
    I -->|"GET /incidents: two full scans"| G["Gap Detector"]
    H --> G
    G --> R["Atomic gaps.json + inactive drafts"]
    G -->|"Daily admission limit"| Q["SQLite proposals queue"]
    Q --> P["Pending suggestions API / review CLI"]
    P --> O["Operator checks evidence, noise and scoring"]
    O -->|"Approve: one transaction"| V["Decision + active_rules registry"]
    O -->|"Reject"| Q
    V -->|"Read afresh each pass"| C
    V --> K["GET /coverage: configured standalone coverage"]
    I --> D["Dashboard / optional Copilot and response path"]
    C -->|"Fresh-ID replay"| G
```

The diagram's replay edge represents an operator-run exercise and comparison,
not an autonomous attack runner. A reported gap never invokes an attack,
approves a rule, or authorizes a Response Controller action.

### Components and boundaries

| Component | Responsibility | Implementation |
| --- | --- | --- |
| M2 producer | Verify a scenario, emit a stable execution event ID and outcome, preserve history independently of forwarding | [Scenario contract](../attack-sim/scenarios/base.py), [logging and HTTP forwarding](../attack-sim/logging_config.py) |
| M3 ingestion and correlation | Persist accepted events, apply grouped and approved rules, commit incidents and exclusive event claims | [Events API](../detection-engine/app/routers/events.py), [correlation](../detection-engine/app/correlation.py) |
| Incident reader | Read every unfiltered incident page twice and require agreeing snapshots | [IncidentClient](../gap-detector/gap_detector/client.py) |
| Gap comparison | Validate/deduplicate history, join exact event IDs, classify outcomes by deadline | [Core](../gap-detector/gap_detector/core.py), [CLI](../gap-detector/gap_detector/cli.py) |
| Draft generator | Produce fixed schema-based inactive single-event proposals for outstanding uncovered scenarios | [Suggester](../gap-detector/gap_detector/suggester.py) |
| Queue and reviewer | Limit admission, preserve exact proposal snapshots, record review decisions, compile supported approved rules | [ReviewQueue and CLI](../gap-detector/gap_detector/review_queue.py) |
| M3 registry reader | Read approved active entries without modifying the queue; fall back to built-ins if unavailable/invalid | [Approved rules loader](../detection-engine/app/approved_rules.py) |
| Inspection APIs | Expose current pending proposals separately from configured standalone coverage | [Pending API](../gap-detector/gap_detector/api.py), [coverage API](../detection-engine/app/routers/coverage.py) |
| Full-batch hook | Save producer history, finish correlation, compare before temporary API shutdown, fail on gaps/incomplete checks | [M2 baseline runner](../tests/run_m2_baseline.py), [hook tests](../tests/test_m2_post_run.py) |

M3 remains the incident store. The Gap Detector reads it and writes separate
reports and queue records; it never fabricates an incident to improve a score.
Dashboard/Copilot/Response Controller consume incidents through their existing
paths. Rule review is a host-local CLI operation, separate from response approval.

### Data and persistence

| Artifact | Contents and lifecycle |
| --- | --- |
| Producer history | Structured `attack_scenario_run` envelopes with `event_id`, timezone-aware timestamp, source, scenario and status. Human CLI result lines may coexist. Keep raw logs private; they may contain tool output. |
| M3 database | Events, incidents and event claims. Claims plus correlation retries prevent an event being assigned again on later passes. Retain incident history for comparison. |
| Gap report | Version 1 JSON with observation time, source/timing configuration, per-run states, counts, suggestions and `proposal_admission`. Replaced atomically after successful processing. Raw messages and credentials are excluded. |
| Review SQLite database | `proposals` holds content-hashed draft snapshots and review metadata; `active_rules` holds supported compiled approved definitions. Default path is the output filename plus `.review.sqlite3`. |

A draft ID identifies a scenario-rule family. A proposal ID is SHA-256 over
the canonical full draft content, including its evidence: changed evidence or
definition creates a distinct proposal requiring review. Replaying identical
content preserves the original decision. The nested draft always retains
`pending_review` and `enabled: false`; the queue's outer status is authoritative.

History parsing rejects malformed scenario records, conflicting duplicates,
empty/inconclusive history and unfinished final lines. Identical IDs deduplicate.
The incident client rejects malformed pages, repeated IDs, changed totals and
disagreeing scans. Two offset scans reduce pagination races but are not a
transactional database snapshot. A busy stream may require retrying later.

Queue admission and report replacement are separate transactions. A report
write failure can leave a queued proposal; content-hash deduplication makes a
retry safe. A queue failure prevents new output publication. Existing output
may therefore be stale: inspect `observed_at` and process health. Polling retries
failed checks; it is not an append-only audit history or a ticket tracker.

### Draft admission, review and activation

Only outstanding `gap` runs generate suggestions. `pending`, `invalid`, and
`late_detection` do not. If any valid run of the same scenario is already
detected or late-detected in the current report, drafting suppresses a redundant
scenario rule; other missed runs remain visible as gaps. Investigate partial
coverage rather than treating the suppressed suggestion as a repaired miss.

Admission defaults to 20 new proposal hashes per queue per UTC day, configured
by `RULE_PROPOSALS_DAILY_LIMIT`. A serialized SQLite transaction counts and
inserts; restarts and review decisions do not replenish quota. Identical drafts
cost no new slot, and zero pauses new admission. Excess drafts remain visible
in output with deferred IDs. A later poll or explicit rerun retries them; there
is no stored backlog or midnight worker. Use one shared queue and consistent
configuration across writers; separate files have separate quotas.

Review transitions are `pending_review → approved` or `pending_review → rejected`.
Reviewer identity and reason are required, and approval also requires confidence
in `[0, 1]`. Approval validates the fixed selector/correlation/template contract
and registers the compiled rule in the same transaction as the decision.
Concurrent decisions allow one winner; a second active rule for the same scenario
fails without replacing it. The CLI does not expose active-rule removal or replacement.

M3 loads the registry at `DETECTION_RULE_REVIEW_QUEUE` on each pass, read-only.
Approval itself creates no incident. The next pass may claim stored historical
events, producing late detections; verify repairs using fresh execution IDs.
Built-in priority is composite, untrusted-registry pull, then same-source burst,
followed by approved single-event fallbacks. Scheduled fallbacks respect composite
partner holding and burst settlement, including isolated candidates. Complete
batch passes treat their input as finished and do not wait. See the reproduced
[timing conflict and fix](integration-findings.md).

### APIs and measurements

| API | Meaning |
| --- | --- |
| M3 `POST /events` | Ingest a structured event; producer history still needs separate capture. |
| M3 `GET /incidents` and `GET /incidents/{id}/events` | Persisted incident membership and contributing evidence. |
| M3 `GET /coverage` | `covered_scenarios / 4 * 100`, counting configured approved standalone rules. Includes per-scenario active IDs and conditional patterns; no rules means 0%, despite grouped coverage. |
| Separate local `GET /rules/suggestions/pending` | Full pending queue records; approved/rejected records excluded. No approval HTTP route is provided. |

Configured coverage, observed per-run detection, and the baseline's expected
pattern scorecard are different measurements. An active rule does not prove
ingestion, scheduler health, a timely incident, or real-world attack coverage.
An unavailable registry yields no standalone coverage and an M3 warning.
The pending API returns 503 on queue failure. Both inspection APIs disable caching.

### Local topology and configuration

M3 is a FastAPI process with its event/incident database and scheduler. The Gap
Detector is a one-shot or polling CLI, with no listener unless the separate
pending API is started. The latter binds to loopback; use a distinct port from
the dashboard. Host CLI writers and M3 must refer to the same queue, even when
container paths differ. See [Compose queue mapping](../gap-detector/README.md#activate-approved-rules-in-m3).

| Setting | Default / effect |
| --- | --- |
| Producer `DETECTION_ENGINE_URL` | Opts attack-sim into HTTP forwarding; save stdout independently. |
| M3 `DATABASE_URL` | Event and incident store; keep disposable tests separate from operational data. |
| M3 `CORRELATION_INTERVAL_SECONDS` | 10 seconds; `0` disables scheduled passes. |
| M3 `DETECTION_RULE_REVIEW_QUEUE` | Unset: built-ins only; set to the shared registry path to use approved rules. |
| Gap CLI `--detection-url` | `http://127.0.0.1:8000`. |
| Gap CLI `--wait-seconds` / `--deadline` | Per-run 330-second allowance or one fixed batch cutoff; mutually exclusive. |
| Gap CLI `--interval` | `0`: one-shot; positive: foreground polling seconds. |
| Generator `--review-queue` / reviewer `--queue` | Explicitly choose a common queue; otherwise generators derive a path from their output file. |
| Writer `RULE_PROPOSALS_DAILY_LIMIT` | 20 per queue per UTC day; nonnegative integer. |

M3 ingestion and the pending API are intended for a trusted local environment;
they do not authenticate event producers or review readers. Local filesystem
permissions protect the queue, and reviewer names are supplied by the operator,
not authenticated identities. Queue history is not tamper-evident. A draft is
neither arbitrary executable code nor response authorization.

For full local start/capture/compare/review commands, use the
[Gap Detector guide](../gap-detector/README.md) and
[M3 coverage start instructions](../detection-engine/README.md#detection-coverage-api).
All scenario execution belongs in the disposable lab described below.

## Definition and decision rule

A **detection gap** is a valid execution of one of the four M2 attack scenarios
for which **no persisted M3 incident references that execution's event ID in
`correlated_event_ids` by the recorded observation deadline**. A missing event
in M3 also qualifies when producer-side evidence proves the scenario ran and
identifies the event that should have arrived.

The four scenarios are `malicious-dependency`, `leaked-secret`,
`compromised-ci-step`, and `typosquatting`. A valid execution reaches its
verification step and yields `details.status` of `success` (attack got through)
or `failure` (attack was defended). Both outcomes require coverage review.
`error`, a blocked environment check, or a missing dependency is an invalid
exercise: repair the setup and rerun it before judging detection. `noop` is
outside this definition.

For a valid run R with emitted event IDs E and deadline D:

```text
detected(R, D) = a persisted incident created by D references an ID in E
gap(R, D)      = valid(R) and not detected(R, D)
```

Record each scenario execution separately. An incident may cover multiple
runs, but it covers a particular run only if it references that run's event
ID. A matching scenario name, timestamp, pattern, summary, or MITRE technique
alone is insufficient. If a future scenario emits multiple required signals,
declare their coverage requirements before running it.

| Observation | Classification and next step |
| --- | --- |
| Valid run, no event received by M3 | Telemetry gap: check emission, forwarding, ingestion, and storage. |
| Event stored, completed correlation produces no referencing incident | Rule coverage gap or rule regression: compare with the declared exercise expectation. |
| Event stored, required correlation passes fail or never run | Correlation execution gap: restore scheduling or storage and replay the exercise. |
| Referencing incident exists, but dashboard or Telegram shows nothing | Presentation or notification issue, outside this detection-gap definition. Record separately. Telegram normally alerts only for critical incidents. |
| Scenario is defended and a referencing incident exists | Prevention and detection both worked; there is no detection gap. |
| Scenario errors before a valid outcome | Invalid exercise; preserve the error and rerun after repairing the setup. |
| Referencing incident appears after D | Late detection: retain the missed deadline and original gap record; link the late incident. |

Missing evidence is **inconclusive**, never proof of coverage. Preserve producer
output and event IDs during the exercise so that an ingestion failure can be
distinguished from a scenario that never ran.

## Observation contract

Before execution, record the revision, configuration, scenario, intended
outcome, expected rule (or explicit absence of a dedicated rule), event IDs,
UTC timestamps, and whether this is a batch or scheduled exercise. Use an
isolated lab with `BANTIS_ENV=range-local` and the scenario cleanup contract.
Use a fresh test database or retain exact event IDs so unrelated exercise
events cannot supply an accidental burst partner.

Set the deadline before examining the result:

- **Batch:** after all expected events are ingested, explicitly complete
  `run_correlation(session)` and query the persisted incidents. Record the
  completion time as D. This checks grouping on a complete batch and does not
  measure scheduler latency. If the pass cannot complete, record a correlation
  execution gap at the planned exercise cutoff rather than waiting forever.
- **Scheduled:** record the enabled `CORRELATION_INTERVAL_SECONDS` (I), an
  ingestion allowance (L), and processing allowance (P). Use a conservative
  exercise cutoff `D = last producer emission time + L + 300 seconds + 2*I + P`.
  This assumes a finite exercise with no further eligible traffic from the
  same source after the last emission. The 300 seconds cover composite waiting
  and the 60-second burst quiet period; the two intervals allow scheduling
  and a confirming pass. For a
  local exercise, L=5s, I=10s, P=5s gives 330s after the last emission. These
  are exercise allowances, not a product latency guarantee. Record observed
  server receipt times and completed pass evidence; if an allowance is missed,
  classify the delay instead of extending D after seeing the outcome.

For scheduled exercises, `CORRELATION_INTERVAL_SECONDS=0` disables detection
passes. Enable the scheduler or deliberately select batch mode before running.
Current scheduled correlation uses server receipt time to hold dependency or
secret candidates for up to 300 seconds, and to settle bursts after 60 seconds
of quiet or a 600-second maximum hold during continuing traffic. If other
same-source traffic continues, isolate the exercise or declare a separate
deadline accounting for that hold before execution. Event timestamps still determine rule grouping:
the same-source window is 60 seconds, the composite window is 300 seconds.
Waiting longer does not make events outside those windows eligible.

At D, read `GET /incidents` without severity, pattern, or time filters, page
through all results using `limit` and `offset`, and check exact event-ID
membership. Preserve the response, query time, total, database identity, and
ingestion/pass evidence. Retrieve `GET /incidents/{incident_id}` and
`GET /incidents/{incident_id}/events` for any match. The dashboard and a missing
notification alone cannot establish the absence of an incident.

## Existing coverage and interpretation

The [M2 baseline](m2-detection-baseline.md) runs all four scenarios together:

| Exercise | Current expected result |
| --- | --- |
| Dependency plus secret within 300 seconds | `composite-dependency-secret` references both event IDs, including when both attacks were defended. |
| Compromised CI step plus typosquatting, same source within 60 seconds | `same-source-burst` references both IDs after scheduled settling, provided another rule has not already claimed them. |
| Any one M2 scenario in isolation, no approved rule configured | No built-in dedicated single-scenario rule. Record a known coverage gap after the deadline. |
| Isolated scenario with an approved active rule configured in M3 | A single-event fallback can detect it after scheduled holds; verify exact event membership and deadline. |
| Invalid `error` outcome | Excluded from correlation; repair the exercise. |

An isolated scenario is an intentional negative case in the current
[rule evaluation](detection-rate-baseline.md). Its lack of an incident can
pass the current implementation tests while still being a coverage gap under
this Purple Team definition. Label it **known coverage limitation**, rather
than changing the existing rule expectation to pretend a regression occurred.
An absent incident that the paired baseline promises is a **regression**.

The baseline's 2/2 expected patterns and 100% detection rate do not prove
independent coverage of four isolated scenarios. Track both pattern-level
scorecards and per-run incident membership. Keep synthetic, fixture-backed,
and live lab results distinct. A prevention failure (`success`) and a detection
gap are separate findings; either can exist without the other.

## Expected response and ownership

For an evidence-backed assessment of generated suggestions, see the
[generated rule quality review](rule-quality-review.md). It contrasts a
useful standalone fallback with a proposal that cannot repair telemetry loss,
preserves exact test-generated examples, and states the missing evidence
required to complete an operational weekly inventory.

The expected response to a gap is an evidence-backed remediation record and a
verified replay, with an explicit owner and next action. A gap record is a
local document or an issue in the team's existing tracker; it is not an M3
incident and must not be inserted into the incident store to improve scores.

| Step | Owner | Required result |
| --- | --- | --- |
| Plan and execute | Exercise operator (Red role) | Declared expectation and deadline, valid run output, event IDs, cleanup result. |
| Observe and register | Detection operator (Blue role) | Incident membership query and evidence; open a gap record when the decision rule is met. |
| Triage together | Red and Blue roles | Reproduce the miss; classify telemetry, correlation execution, rule regression, or known coverage limitation; assign priority, owner, and due date. |
| Repair | Assigned component maintainer | Correct producer/transport/storage/scheduling/rule behavior, or propose a scoped new rule with benign negative cases. Link the change and regression check. |
| Verify | Detection operator, reviewed by exercise operator | Repeat the original conditions, verify persisted event-ID membership and declared pattern, check noise and cleanup, attach before/after evidence. |
| Close or accept | Exercise lead | Close only with passing replay evidence, or record a time-limited risk acceptance with rationale, approver, review date, and compensating control. |

One local operator may fill all roles, but must record who performed each step.
At exercise review, assign every open gap an owner, target date, and next
checkpoint. Prioritize a successful attack without an incident and regressions
of promised coverage ahead of a defended attempt with a documented coverage
limitation. Record impact and exposure explicitly; priority is a triage choice,
not the incident severity or confidence score.

First locate the earliest failed boundary: scenario verification → event
emission → HTTP forwarding/acceptance → stored event → correlation pass →
persisted incident membership. Inspect producer stderr as well as HTTP results:
forwarding failures can be swallowed by logging. Preserve the original event
IDs and timestamps; reruns need fresh IDs to avoid duplicate ingestion and
prior event claims. Do not add an unrelated second scenario just to make the
original isolated miss appear detected.

A gap alone does not authorize containment or any Response Controller action.
Copilot recommendations cannot repair missing M3 incidents. Any operational
response follows the existing [controller policy and approval
controls](response-controller-security.md); this loop produces detection work
and verification evidence.

### Gap record template

Copy this template for each miss; replace placeholders with observed values.
Do not include real credentials or unredacted tool output.

```text
Gap ID / title:
State: open | triaged | remediation | verification | closed | risk-accepted
Scenario / MITRE technique / revision / environment:
Exercise mode / configuration / database identity:
Producer outcome (success or failure) / verification evidence:
Event IDs / emitted UTC / received UTC (or missing):
Expected coverage / rule / baseline reference:
Deadline UTC / L / I / P (scheduled) or completed batch pass:
Observed incident IDs: none, or IDs with exact event membership
Evidence: producer output, ingestion result, stored event, pass logs,
          paginated incident query and observation time
Classification: telemetry | correlation execution | rule regression |
                known coverage limitation
Impact / priority / rationale:
Root cause / remediation hypothesis:
Owner / target date / next checkpoint:
Change reference / regression check / benign negative cases:
Retest run IDs / new event IDs / incident IDs / before-and-after result:
Cleanup result:
Closure reviewer and date, or risk approver / rationale / review date /
compensating control:
```

Keep accepted gaps visible in the coverage inventory; risk acceptance is not
successful detection. Reopen a closed gap if the same conditions miss again.

## Verification and closure criteria

Review these cases when applying the workflow:

1. A paired M2 baseline produces both expected patterns and all four run IDs
   are represented through their event IDs: no gap.
2. An isolated valid `compromised-ci-step` without an approved active fallback produces an event but no incident:
   open a known coverage limitation, even if a different run has an incident.
3. A valid defended attempt loses its forwarding event: open a telemetry gap;
   prevention did not establish detection.
4. A missing tool produces `error`: repair and rerun, without claiming a miss.
5. Scheduled correlation has not reached its hold deadline: keep observing;
   failed or disabled passes at the cutoff require correlation execution triage.
6. A matching incident is on a later API page: it counts as detection. A
   dashboard delay or missing high-severity Telegram message does not undo it.
7. A fix replays the original isolated conditions and produces the declared
   referencing incident within D: verify benign cases and close. Adding a burst
   partner, changing the deadline afterward, or accepting risk cannot satisfy
   this closure condition. A late incident retains a latency finding until a
   fresh replay meets the agreed deadline.

Existing checks, run from the repository root with component dependencies
installed, validate current rules, scheduling, and scorecards:

```bash
range/.venv/bin/python detection-engine/tests/evaluate_correlation_rules.py
(cd detection-engine && ../range/.venv/bin/python -m pytest tests/test_correlation.py tests/test_scheduler.py tests/test_scorecard.py -q)
(cd gap-detector && ../range/.venv/bin/python -m pytest tests -q)
range/.venv/bin/python -m pytest tests/test_e2e_composite_incident.py tests/test_m2_post_run.py -q
git diff --check
```

These checks exercise the automated comparison, drafting, queue and controlled
integration paths. They do not replace operator triage or establish live-range
coverage. Each remediation needs its exact original miss and suitable benign
cases, followed by a fresh-ID replay under the original conditions.