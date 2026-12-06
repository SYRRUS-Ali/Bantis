# M7 Closure: Purple Team Loop

## Delivered scope

M7 completes the local feedback mechanism between M2 execution evidence and
M3 detection improvements. It automates comparison, drafting and queue admission;
triage, rule approval, operational exercise planning and closure remain operator
responsibilities. The [architecture guide](purple-team-loop.md) describes the
implemented boundaries rather than a future autonomous remediation system.

| Area | Delivered behavior | Evidence |
| --- | --- | --- |
| Gap definition | Exact execution event membership by a declared deadline; success and defended failure are valid, errors invalid | [Workflow](purple-team-loop.md#definition-and-decision-rule), [comparison tests](../gap-detector/tests/test_gap_detector.py) |
| Comparison service | Saved producer history, stable paginated incident scans, per-run states, one-shot/polling, atomic reports and preserved prior output on failure | [CLI](../gap-detector/gap_detector/cli.py), [HTTP integration](../gap-detector/tests/test_detection_integration.py) |
| Post-run hook | Full-batch baseline captures producer history, completes correlation, checks gaps before API shutdown, retains per-run evidence and fails on gaps/inconclusive checks | [Runner](../tests/run_m2_baseline.py), [hook tests](../tests/test_m2_post_run.py) |
| Rule suggestions | Fixed inactive scenario selectors, evidence references, validation examples, outcome exclusions, suppression for already observed same-scenario coverage | [Suggester](../gap-detector/gap_detector/suggester.py), [tests](../gap-detector/tests/test_suggester.py) |
| Review and activation | Durable content-hashed snapshots, explicit reason/reviewer/confidence, atomic decision and supported-rule registration, read-only registry loading in M3 | [Review queue](../gap-detector/gap_detector/review_queue.py), [registration tests](../gap-detector/tests/test_rule_registration.py) |
| Pending API | Loopback read-only `GET /rules/suggestions/pending`, authoritative status filtering, no-store responses and queue failure reporting | [API](../gap-detector/gap_detector/api.py), [API tests](../gap-detector/tests/test_api.py) |
| Standalone coverage | `GET /coverage` counts active standalone rules over four M2 scenarios, reports conditional patterns separately, reloads current registry state | [Endpoint](../detection-engine/app/routers/coverage.py), [coverage tests](../detection-engine/tests/test_coverage_endpoint.py) |
| Queue flood control | Default 20 new hashes per queue per UTC day, serialized admission, restart persistence, duplicate exclusion and visible deferral | [Rate-limit tests](../gap-detector/tests/test_proposal_rate_limit.py) |
| Deliberate rule removal | Isolated control and missing-composite cases run real scenario classes through logging, HTTP ingestion, M3 persistence and gap CLI; missing rule yields gaps and pending drafts | [E2E test](../tests/test_e2e_composite_incident.py) |
| Evidence review | Preserved test-generated drafts assessed individually, including a useful fallback candidate and a rule that cannot repair missing telemetry | [Quality review](rule-quality-review.md), [snapshot](evidence/rule-review/integration-proposals.json) |
| Timing integration fix | Approved fallbacks wait for source-cluster settlement, preserving grouped-rule priority in scheduled passes | [Findings](integration-findings.md), [regressions](../detection-engine/tests/test_approved_rules.py) |

## What closure means

The implemented mechanism and its controlled verification are ready for local
review. Closure does not assert production readiness, four independently proven
attack detections, completion of a human operational weekly review, or that
all integration problems have been found. There is no new automatic response
authority and no rule approval by a model provider.

The default standalone coverage is 0/4 when no approved registry is configured.
Existing grouped rules still detect their declared paired/burst cases. An
approved rule changes configured coverage, not the historical outcome of an
exercise. A fresh-ID replay with exact persisted incident membership and the
original deadline is required to verify remediation.

## Verification at closure

The local verification commands and their results are recorded below. Suites
run separately because components use independent import roots.

| Suite | Result | Scope |
| --- | --- | --- |
| `detection-engine/tests` | 130 passed | Correlation, scheduling, approved rule loading, timing priority, persistence and coverage API |
| `gap-detector/tests` | 112 passed | Comparison, drafting, review, registration, API, rate limiting and HTTP activation |
| Root composite E2E and post-run hook files | 8 passed | Existing composite, removed-rule control, proposals, post-run evidence and interrupted-batch checks |

These results describe local SQLite and loopback test environments. Docker and
gitleaks subprocess results in scenario integration fixtures are stubbed. The
post-run tests supply controlled scenario outcomes rather than running attacks.
The removal exercise explicitly invokes a scheduled-style pass against a disabled
background scheduler and declares a fixed cutoff; it does not prove that every
fallback window has expired. The activation fixture ages one stored test receipt
time to avoid sleeping, so it is not an operational latency measurement.

No live provider, remote repository, Docker-backed range, Postgres deployment,
remote CI run or complete operational weekly archive was verified for this
closure. HTTP tests can emit upstream asyncio/websocket deprecation warnings.

### Reproduce locally

From the repository root:

```bash
python3 -m venv range/.venv
range/.venv/bin/python -m pip install -r detection-engine/requirements.txt -r attack-sim/requirements.txt httpx
(cd detection-engine && ../range/.venv/bin/python -m pytest tests -q)
(cd gap-detector && ../range/.venv/bin/python -m pytest tests -q)
range/.venv/bin/python -m pytest tests/test_e2e_composite_incident.py tests/test_m2_post_run.py -q
git diff --check
```

Loopback listeners must be permitted. Tests use temporary stores and do not
approve operational proposals or change a real remote repository. For broader
platform integration, follow the [root test guide](../tests/README.md); those
additional suites are outside the result table above.

## Release handoff

Proposed tag: **`v1.1.0-purple-team-loop`**. The repository already has a
`v1.0.0` release tag; a new minor version identifies the additional feedback-loop
capability without reusing that released version. This is a proposed label,
not a claim that release metadata or a Git tag was created.

After reviewing and committing the intended M7 changes, an operator can create
the annotated tag locally on the reviewed commit:

```bash
git tag -a v1.1.0-purple-team-loop -m "M7: Purple Team loop with reviewed detection improvements"
```

Confirm the target commit before running the command. No commit, tag creation,
push or publication is performed as part of this documentation change. The
root README keeps the existing released version and links this milestone
handoff; any future publication remains a separate operator action.

## Known limitations and follow-up

| Limitation | Required follow-up |
| --- | --- |
| Missing operational weekly queue/archive | Obtain all source queues and evidence, define the review window, assess every distinct proposal and record actual operator decisions; test fixtures do not satisfy this. |
| Telemetry gaps still generate candidate rules | Establish the earliest failed pipeline boundary before approval. A rule cannot fix missing ingestion or scheduler failure. |
| Lab-result selectors and uncalibrated scoring | Evaluate benign exercise noise and confidence with representative evidence. Do not claim equivalent real-world activity is detected. |
| Shared local filesystem trust | M3 ingestion/pending inspection lack authentication; reviewer names are operator-supplied, and queue history is not tamper-evident. Keep local permissions and trusted-host assumptions explicit. |
| Offset incident pagination | Two agreeing scans are not an atomic snapshot; continuing writes can make checks inconclusive and require retry. |
| Report and queue are separate transactions | A failed report write can leave a queued proposal. Inspect freshness and use content-hash deduplication on retry. |
| Per-file daily limit and deferred candidates | Cooperating writers must share a queue and configuration. Deferred drafts need a later poll/rerun; deleting history resets consumption. There is no global multi-host quota or durable deferred backlog. |
| Active rule lifecycle | CLI supports approval and rejection, not replacement/removal of an active scenario rule. Design lifecycle operations before relying on automated rule evolution. |
| Timing and rule priorities | Wait for composite and burst holds; continuing traffic can extend waiting. Changing the cutoff after a miss or adding a partner cannot validate the original isolated case. |
| Deployment evidence | Run fresh-ID exercises on the intended deployment, measure actual latency, and validate Postgres/range integration before claiming those properties. |

The earlier [M3 closure](m3-closure.md) remains historical. Current runtime
behavior and M7 limitations are described here and in the architecture guide.