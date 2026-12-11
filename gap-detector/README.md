# Gap Detector

A read-only comparison service for the [Purple Team loop](../docs/purple-team-loop.md).
It reads the producer-side attack-sim log and every page of the Detection
Engine incidents API, then writes a JSON report identifying valid M2 runs
without a referencing incident. It requires Python 3.10+ and the standard
library only. It does not run attacks, create incidents, or execute responses.
Outstanding gaps also produce inactive correlation-rule drafts through the
[scenario-to-rule suggester](#scenario-to-rule-suggester).

## Capture the attack history

Keep the structured stdout from your existing lab exercise. From the repository
root, this is an example capture command for an explicitly selected scenario:

```bash
mkdir -p /tmp/bantis-purple
chmod 700 /tmp/bantis-purple
(cd attack-sim && BANTIS_ENV=range-local DETECTION_ENGINE_URL=http://127.0.0.1:8000 python cli.py run compromised-ci-step) >> /tmp/bantis-purple/attack.log
```

Only run this in the disposable lab described in the [scenario
reference](../docs/scenarios.md). Capture stdout for every run under review;
keep stderr separately for forwarding and cleanup diagnostics. Structured JSON
lines and the CLI's ordinary result lines can coexist. The detector ignores
unrelated log records and `noop`, excludes `error` outcomes from coverage
decisions, and deduplicates identical event IDs. A conflicting duplicate,
malformed scenario record, empty history, or incomplete final line makes the
check inconclusive. In polling mode an unfinished line is retried on the next
pass. It never silently substitutes the Detection Engine's limited recent-event
feed for the producer history, so a lost forwarded event can still be flagged.

## Run once or as a service

The full [M2 baseline runner](../docs/m2-detection-baseline.md#automatic-post-run-gap-check)
automatically runs a one-shot comparison after its batch correlation pass,
using that pass's completion time as a fixed deadline. It captures producer
history and retains the report and review queue in a unique evidence directory.
Gaps or incomplete comparisons fail the baseline. Individual scenario CLI
replays continue to use the manual capture and comparison commands below.

With the Detection Engine running, from the repository root:

```bash
cd gap-detector
python -m gap_detector --history /tmp/bantis-purple/attack.log --output /tmp/bantis-purple/gaps.json
```

Add `--interval 10` to keep checking in the foreground, suitable for a local
process supervisor. Ctrl+C stops it. `--detection-url` defaults to
`http://127.0.0.1:8000`; `--timeout` sets the positive HTTP timeout in seconds
(default 5). No additional listener or database service is needed. A local
SQLite review queue is created beside the report (see below). Keep the history,
output, and queue paths distinct and use a single writer per report file.

The default deadline for each run is its producer timestamp plus 330 seconds:
5 seconds ingestion allowance + 300 seconds settling + two default 10-second
scheduler intervals + 5 seconds processing allowance. This assumes an isolated,
finite exercise, synchronized clocks, and no continuing same-source traffic
extending a burst. Set `--wait-seconds` before execution to match your actual
scheduler, ingestion, and hold configuration; ongoing traffic can require the
600-second maximum burst hold plus ingestion and scheduling allowances.
The detector does not inspect or enable the scheduler. Disabled or failing
correlation can cause a gap that needs operator triage.

For a grouped exercise or batch pass, prefer one fixed deadline declared by
the exercise plan. Replace the timestamp with your exercise's UTC cutoff:

```bash
python -m gap_detector --history /tmp/bantis-purple/attack.log --output /tmp/bantis-purple/gaps.json --deadline 2026-11-25T12:10:00Z
```

`--deadline` and `--wait-seconds` are mutually exclusive. For a batch exercise,
explicitly complete correlation and use its completion time as the deadline.
The service never triggers correlation itself. It rejects future producer
events and deadlines preceding a run. Do not change the timing configuration
after seeing a miss: retain the original report and use fresh event IDs for
retests. The timing settings are included in every report.

## Report contract

Each `runs` entry includes `event_id`, scenario, attacker status, producer
timestamp, deadline, state, matching incident IDs, and first detection time.
Raw messages, artifacts, credentials, and tool output are excluded.

| State | Meaning |
| --- | --- |
| `pending` | Valid run, no referencing incident, observation deadline not reached. |
| `detected` | A persisted incident references the exact event ID and was created at or before the deadline. |
| `gap` | Valid `success` or defended `failure`, deadline reached, no referencing incident found. |
| `late_detection` | A referencing incident exists, but its earliest creation time missed the deadline. The gap remains visible. |
| `invalid` | Scenario returned `error`; repair the exercise before judging coverage. |

The same composite incident may cover several runs. Unrelated incidents never
count, even if their scenario or pattern names match. Gaps and late detections
use the stable identifier `gap:<event_id>`. Repeated checks replace the report
without adding duplicate gap entries. This is a current-state report, not an
append-only audit log or a remediation tracker; archive reports with the
exercise evidence. It relies on incident history remaining retained and
immutable. A database reset/deletion or changing the captured history can
change later results.

The report includes `schema_version`, `observed_at`, `complete`, source
configuration, and counts for all five states. `complete: true` means the
comparison succeeded; pending and invalid runs are not evidence of coverage.
The service performs two full, agreeing incident scans with stable totals and
no repeated IDs. API failures, malformed responses, or pagination changes make
the check fail and preserve the previous report. Offset pagination is not a
transactional snapshot; frequent incident arrivals can prevent a successful
comparison until a quiet interval. Scans are limited to one million incidents.

One-shot exit codes: `0` means a completed comparison with no gaps or late
detections (inspect pending/invalid counts), `1` means gaps or late detections,
and `2` means an incomplete check or invalid configuration. Polling emits a
JSON status line on success and an error status on stderr on failure, retaining
the previous report. Consumers must check `observed_at` and process health;
a retained report is not proof that the latest check succeeded.

The service reports unmatched evidence, not its root cause. Use the Purple Team
workflow to distinguish telemetry loss, failed correlation, and rule coverage
limitations, assign an owner, and verify a repair. Isolated M2 scenarios lack
dedicated rules today and can correctly appear as gaps while current rule
tests pass. No automatic ticket creation, notifications, or containment is added.

## Scenario-to-rule suggester

Every successful comparison now includes `rule_suggestions`, generated locally
from the canonical [event schema](../docs/event-schema.md#attack_scenario_run).
No provider, network call, or additional dependency is needed for drafting.
The existing incident queries still run as part of the gap check.

Only outstanding `gap` entries produce drafts. `pending`, `invalid`, and
`detected` runs produce none. `late_detection` remains a timing finding, rather
than prompting a redundant coverage rule. Multiple gaps for the same scenario
produce one draft containing sorted gap IDs, event IDs, and observed outcomes.
If another valid run of the same scenario is `detected` or `late_detection` in
the same report, no new rule is suggested for that scenario. This partial
coverage needs pipeline or rule-condition investigation. Missed runs remain
`gap` entries with their exact event IDs, counts, and failing exit code; a
detected run never establishes full coverage of the scenario. Coverage of a
different scenario does not suppress suggestions. Suppression uses only the
current report; it does not remove proposals already retained in the queue.
The draft ID is stable across replays; the report continues to represent the
current exercise rather than accumulated review history.

To generate a separate draft file from an existing complete report, run from
`gap-detector/`:

```bash
python -m gap_detector.suggester --report /tmp/bantis-purple/gaps.json --output /tmp/bantis-purple/rule-drafts.json
```

The offline command accepts a complete version 1 gap report, including reports
created before automatic drafting was added. It validates timestamps, counts,
scenario names, gap IDs, and gap evidence. Unsupported, incomplete, or
contradictory evidence leaves the previous output intact. Exit `0` means a
successful generation, including an empty draft list; exit `2` means invalid
input, configuration, or a write failure. Input and output must be different
files. The service's existing gap exit codes are unchanged.

Each suggestion contains:

- A stable `draft_id`, `status: pending_review`, and `enabled: false`.
- Schema fields and a selector for `source=attack-sim`,
  `event_type=attack_scenario_run`, the scenario name, and status in
  `success` or `failure`. `error` outcomes never match.
- A proposed single-event correlation: one event, grouped by `event_id`, with
  `window_seconds=0`. A fresh run can match without an unrelated burst partner.
- An incident blueprint with a scenario-specific pattern, the contributing
  event ID, technique field, summary, and proposed severity for each outcome.
  `confidence` is unset until a reviewer chooses and evaluates scoring.
- References to the observed gaps, a rationale, integration review steps, and
  complete positive and negative event examples with expected match results.

For example, an isolated `compromised-ci-step` gap proposes this selector:

```json
{
  "source": "attack-sim",
  "event_type": "attack_scenario_run",
  "details.scenario": "compromised-ci-step",
  "details.status": ["success", "failure"]
}
```

Selector keys use event-schema paths; array values mean membership. The
`matches_draft(draft, event)` function previews that fixed selector format and
checks for an event ID and a timezone-aware event timestamp. It does not execute
rule text or create incidents. Drafts use documented common fields rather than
requiring optional artifacts, scanner return codes, tool output, exact event
IDs, or a second scenario. Technique IDs are taken from the scenario contract.
Raw log messages, credentials, and tool output are omitted from the drafts.

Generated JSON remains an immutable review blueprint. Manual approval compiles
supported scenario selectors into the queue's `active_rules` registry. M3 reads
that registry when configured as described below. Rules cover instrumented lab
scenario results, not equivalent activity outside attack-sim.

Before approving a draft, confirm ingestion and scheduling worked. A missing
forwarded event or failed correlation pass needs a pipeline repair rather than
a new rule. Review noise from legitimate lab replays and preserve current
grouped coverage. In particular, a dependency or secret fallback must respect
the 300-second composite partner hold and composite priority before claiming
its event. Decide ordering relative to `same-source-burst`, reuse event-claim
deduplication, calibrate scoring, and test both isolated and grouped cases.
Close the gap only after the original conditions pass with fresh event IDs.

## Human review queue

### Daily proposal limit

Each queue admits at most **20 new proposals per UTC calendar day** by default.
Set `RULE_PROPOSALS_DAILY_LIMIT` to a nonnegative integer in every writer's
environment to change the cap; `0` pauses new admissions. Invalid values fail
the check and preserve the previous output. For example, from `gap-detector/`:

```bash
RULE_PROPOSALS_DAILY_LIMIT=10 python -m gap_detector --history /tmp/bantis-purple/attack.log --output /tmp/bantis-purple/gaps.json
```

The limit is shared by service and offline generation when they use the same
queue file. Use one shared `--review-queue` and consistent configuration for
all writers; separate queues have separate quotas. A SQLite write transaction
serializes counting and insertion across processes. Stored creation times
preserve consumption across restarts, with a new allowance at midnight UTC.
Approving or rejecting a proposal does not release its slot. Identical
content hashes, including repeats within one batch, consume no additional
slots; changed proposal content counts as new. Existing queue entries remain
available for review even when the limit is zero.

Excess proposals are deferred rather than inserted. Drafts and gap findings
remain in the report, and existing comparison exit codes are unchanged. The
service report includes `proposal_admission` with `daily_limit`, `inserted`,
`existing`, `deferred_proposal_ids`, and `resets_at`. The offline generator
emits the same admission summary on stdout while preserving its draft-file
format. Counts refer to unique content hashes in that submission. A draft's
presence in the report alone does not mean it entered the queue.

There is no deferred backlog or automatic midnight job: a later polling pass
or explicit rerun retries the drafts against the new day's allowance. Keep
the original evidence if a gap might disappear before that retry. This cap
limits queue admission, not computation or the number of drafts in a report.
Retain queue history: deleting entries or replacing the queue also removes
the usage records. Existing entries above a newly lowered cap are retained,
and new admissions wait until the next day or a configuration change.

### Queue operations

Both the comparison service and the offline suggester submit every proposal
before publishing their JSON output. New proposals stop at `pending_review`
(pending review), with `enabled: false`, following M4's human-in-the-loop
principle. The default queue path is the full output filename followed by
`.review.sqlite3`, for example `/tmp/bantis-purple/gaps.json.review.sqlite3`.
Pass `--review-queue /tmp/bantis-purple/review.sqlite3` to either generator to
share a queue across output files. New queue files use owner-only permissions.

From `gap-detector/`, inspect the pending queue and a specific proposal:

```bash
python -m gap_detector.review_queue --queue /tmp/bantis-purple/gaps.json.review.sqlite3 list
python -m gap_detector.review_queue --queue /tmp/bantis-purple/gaps.json.review.sqlite3 show <proposal_id>
```

Use the full `proposal_id` printed by `list` or `show`. It is a SHA-256 hash of
the exact draft, including its evidence, selector, and integration checklist.
Review the complete draft, examples, and original gap evidence before deciding:

```bash
python -m gap_detector.review_queue --queue /tmp/bantis-purple/gaps.json.review.sqlite3 approve <proposal_id> --confidence 0.65 --reviewer ali --reason "Reviewed positive and benign replay cases and scoring"
python -m gap_detector.review_queue --queue /tmp/bantis-purple/gaps.json.review.sqlite3 reject <another_proposal_id> --reviewer ali --reason "Missing telemetry needs repair before adding coverage"
python -m gap_detector.review_queue --queue /tmp/bantis-purple/gaps.json.review.sqlite3 list --status all
```

Only `pending_review → approved` and `pending_review → rejected` are allowed.
Reviewer, reason, and UTC decision time are persisted with the original draft.
Blank identities/reasons, unknown IDs, and repeat decisions fail; concurrent
decisions allow one winner. Exit codes are `0` for success and `2` for failure.
The CLI relies on local filesystem access; reviewer names are operator-supplied,
not authenticated identities, and this SQLite history is not tamper-evident.

Repeated polling or regeneration of an identical draft preserves its decision
and creates no duplicate. Changed draft content, including changed gap evidence,
gets a new proposal ID and starts pending again; approval never transfers to a
changed rule. Old proposals remain visible even if a later report has no gaps.
Use `list --status approved` or `--status rejected` to filter decisions.

Generated reports and the nested `draft` remain immutable snapshots with
`enabled: false`; the outer queue status records the decision. Queue records
include `active_rule` with the registered rule and reviewed confidence, or `null`
when no rule was registered for that proposal. Approval requires
`--confidence` between 0 and 1, inclusive. The example score is illustrative;
evaluate it against your replay evidence. Only the currently generated fixed
scenario selector, single-event correlation, and incident template are supported.
Changed executable definitions fail approval and remain pending. Rejection never
registers a rule. Approval and registration commit in one SQLite transaction;
a failed write or a second active rule for the same scenario rolls back the
decision. Existing historical approvals are not automatically activated. Rule
replacement and removal are not exposed by this CLI.

### Activate approved rules in M3

Initialize a shared queue and start M3 from the repository root:

```bash
PYTHONPATH=gap-detector python3 -m gap_detector.review_queue --queue /tmp/bantis-purple/review.sqlite3 list
cd detection-engine
DETECTION_RULE_REVIEW_QUEUE=/tmp/bantis-purple/review.sqlite3 ../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Use the same absolute path with `--review-queue` when generating proposals and
`--queue` when reviewing them. An approved rule is loaded on the next correlation
pass without a restart. With the scheduler disabled, run correlation manually.
The registry is opened read-only by M3. If unset, only built-in rules run. A
missing, unreadable, or invalid registry logs a warning and leaves built-in
detection running; repair the path/permissions before checking fallback coverage.

For the root Compose stack, place the queue in the host's existing
`$BANTIS_ORCHESTRATION_STATE/detection-data/review.sqlite3` directory and set
`BANTIS_RULE_REVIEW_QUEUE=/data/review.sqlite3` before starting the stack.
The existing detection data mount provides access; the runtime UID must be able
to read the owner-only queue. Paths supplied to the host CLI still use the host
filename. Recreate the container after changing this environment configuration.

Approved rules run after composite, untrusted-registry, and same-source-burst
rules. Scheduled passes keep dependency/secret candidates available for their
300-second composite partner window before applying a fallback. Other scheduled
fallbacks wait for the source cluster to settle (60 seconds of quiet or the
600-second maximum hold), so approval cannot split a growing burst. Batch
correlation still treats its input as complete. Matching success
and failure outcomes produce high and medium severity respectively, with the
reviewed confidence score and scenario's canonical MITRE technique. Existing
incident claims prevent duplicate incidents across passes and restarts. Approval
does not create an incident itself; the next pass also evaluates stored unclaimed
events, so historical gaps can produce late incidents. Verify repairs with fresh
event IDs and inspect `GET /incidents?pattern=scenario-<scenario>` or the dashboard
incident list. Keep the same registry configured after restart.

A failed queue write prevents publishing a new report and retains the previous
output. Queue insertion and report replacement are separate commits: a failed
report write may leave a pending proposal in the queue. A retry is safe and
idempotent; it does not activate anything. Existing pre-queue reports can be
imported by rerunning the offline suggester against their complete gap report.

### Pending proposals endpoint

Serve the same queue over a local HTTP endpoint, using only the standard library.
From the repository root:

```bash
cd gap-detector
python -m gap_detector.api --queue /tmp/bantis-purple/gaps.json.review.sqlite3 --port 8200
```

In another terminal:

```bash
curl --fail http://127.0.0.1:8200/rules/suggestions/pending
```

The response is `{"items": [...]}`, containing full queue records in creation
order, filtered by the authoritative outer `pending_review` status. An empty
queue returns `{"items": []}`. Approved and rejected records are excluded,
even though their nested draft snapshots retain their original status.
Each request reads current persisted decisions and returns `Cache-Control:
no-store`. A missing queue is initialized empty, as with the review CLI; use
the exact `--review-queue` path passed to the generator when overriding defaults.
Queue failures return HTTP 503 with a generic JSON error. Unknown routes return
404 and methods other than GET return 405. The server binds only to
`127.0.0.1`, has no authentication, and is intended for local inspection.
Use the existing CLI for review decisions; this endpoint never activates rules.

### Compliance coverage endpoint

`GET /coverage/compliance` exposes **mapped detection coverage** from a saved
M7 gap report. Every newly generated service report includes the same metric
under `compliance_coverage`; CLI status output includes its percentage and
whether the mapping is complete. Existing gap exit codes are unchanged.

The calculation is:

```text
100 × distinct mapped CSF outcomes with at least one timely detected M2 run
    / all distinct CSF outcomes assigned to M2's emitted techniques
```

The current denominator is three outcomes: `ID.RA-09`, `PR.DS-01`, and
`PR.PS-01`. It comes from the canonical
[manual mapping](../docs/compliance-mapping.md), restricted to the three
emitted techniques. Contextual secondary techniques do not count. Dependency
and typosquatting share one outcome and cannot inflate the numerator by
running repeatedly. Valid `success` and defended `failure` runs can contribute,
but only when their state is `detected`; late, pending, invalid and gap states
do not contribute. Approval of a rule alone does not count.

For example, a timely dependency/secret composite covers two of three mapped
outcomes (66.67%). A timely compromised-CI run adds the third outcome (100%).
Per-outcome run-state counts retain
gaps even when another run covers the same outcome. One detected run is not
proof that every scenario assigned to that outcome is covered. `observed`
indicates whether the report includes any run for the outcome; unobserved
outcomes stay in the denominator and are not fabricated as gap records.

This percentage is neither organizational compliance nor proof of implemented
controls, mitigation effectiveness or all-CSF coverage. It differs from M3's
configured standalone-rule `/coverage` endpoint and from scenario detection
rates. `covered_controls`/`total_controls` describe only these mapped outcomes.

Use an existing completed report or run the comparison against your Detection
Engine first. From the repository root:

```bash
cd gap-detector
../range/.venv/bin/python -m gap_detector --history /tmp/bantis-purple/attack.log --output /tmp/bantis-purple/gaps.json
../range/.venv/bin/python -m gap_detector.api --queue /tmp/bantis-purple/gaps.json.review.sqlite3 --report /tmp/bantis-purple/gaps.json --port 8300
```

In another terminal:

```bash
curl --fail http://127.0.0.1:8300/coverage/compliance
```

The comparison may exit 1 for genuine gaps; the API can still inspect its
completed report. The API reads the file and mapping afresh, validates the
report contract, returns `observed_at`, basis, counts, per-outcome evidence
IDs and `Cache-Control: no-store`. It can read older version 1 reports without
an embedded coverage metric. It does not run comparison or refresh evidence
on its own: inspect `observed_at` and regenerate/poll the report as needed.

Missing/unconfigured or malformed reports return generic HTTP 503 rather than
a false zero. An absent or unassigned required technique mapping returns
`mapping_complete: false`, its IDs in `unmapped_mitre_techniques`, and
`coverage_percentage: null`; known-outcome details remain available. An invalid
or unreadable mapping file makes the request unavailable. Keep the canonical
JSON with the deployed repository. The optional `--report` leaves the existing
pending endpoint usable without coverage configuration; non-GET requests
return 405. No queue decisions, incidents or report files are changed by reads.

## Validation

### Deliberate M3 rule removal

From the repository root, run the controlled end-to-end exercise:

```bash
python3 -m venv range/.venv
range/.venv/bin/python -m pip install -r detection-engine/requirements.txt -r attack-sim/requirements.txt httpx
range/.venv/bin/python -m pytest tests/test_e2e_composite_incident.py -v
```

The `control` case runs the real dependency and secret scenario classes through
producer logging, HTTP ingestion, persisted M3 correlation, and the gap-detector
CLI: two detected runs, no gaps, no proposals. The `missing-composite-rule` case
temporarily removes only the composite finder in the test process: both events
are stored, but a scheduled correlation pass produces no incident. The CLI
returns exit code 1, reports two exact-event gaps, and persists two inactive
scenario replacement proposals awaiting review. Running the CLI twice also
checks that proposals are not duplicated and no incidents are created by drafting.

Each case uses a temporary SQLite database and loopback server. Docker and
gitleaks subprocess results are stubbed using the existing scenario fixture;
this does not validate those external tools or the deployed range. The scheduler
is disabled and its correlation pass is invoked explicitly. A fixed deadline
after that pass avoids sleeping; the normal composite partner hold prevents
generic burst detection from masking the removed rule. This demonstrates the
gap at that declared cutoff, not permanent loss after all fallback windows.
Production rules are restored automatically, and no proposal is approved.
Inspect `tests/test_e2e_composite_incident.py` for assertions and run with
`--basetemp=/tmp/bantis-rule-removal-evidence` to retain `attack.log`, `gaps.json`,
and `gaps.json.review.sqlite3` under each case's temporary directory. Use a fresh
dedicated basetemp path because pytest clears it on each run.

Install pytest and the Detection Engine dependencies in your test environment.
From the repository root with the shared environment:

```bash
(cd gap-detector && ../range/.venv/bin/python -m pytest tests -q)
git diff --check
```

Unit tests cover deadline boundaries, both attacker outcomes, exact membership,
multiple runs per incident, late detection, pagination, malformed input,
deduplication, polling recovery, exit codes, and atomic report preservation.
The integration test starts a temporary Detection Engine with SQLite and its
real scheduler, formats producer records with attack-sim's actual formatter,
ingests events over HTTP, and invokes the real gap-detector CLI. It verifies
both a stored isolated miss and an event lost before ingestion, and preserves
the report when the API stops. It needs loopback listeners; it runs no attack
scenarios, creates no commits, and uses no external services.

Suggester checks cover all four scenario schemas, successful and defended
outcomes, grouping and stable IDs, rejected or excluded evidence, selector
previews, and offline generation. The integration test verifies that the live
gap-detector CLI embeds drafts, offline regeneration produces identical output,
example envelopes validate against the Detection Engine schema, and drafting
does not change stored incidents.

Queue checks cover restart persistence, deduplication, content-bound decisions,
changed proposals requiring fresh review, concurrent decisions, required reviewer
and reason, inactive proposals, CLI operations, and retaining reports on queue
failure. The live integration check also approves queued proposals and verifies
that incident storage remains unchanged.

The existing `security-e2e` CI job runs this suite, and changes under
`gap-detector/` trigger that workflow for pushes and pull requests.