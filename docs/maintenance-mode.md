# Maintenance mode and diploma preparation

## Priority and operating rule

Diploma preparation is the primary workstream from this transition onward.
Bantis enters maintenance mode: preserve the demonstrated M7 behavior, fix
reproducible regressions, and produce the small evidence package defined in
the [M8 scope](m8-scope.md). Existing operational limitations remain visible in
the [M7 closure](m7-closure.md).

The requested cadence is a minimum of **two substantive, reviewable commits
per day**, made manually after review. This is a work-planning rule, not a
claim about commits already made, an automated schedule, or a security metric.
Keep diploma study blocks protected; plan the two maintenance tasks before
starting the session.

## Daily maintenance session

Budget 30–45 minutes per day for the following routine. This is an initial
planning assumption; adjust it explicitly if the actual study timetable differs.

| Step | Budget | Useful result |
| --- | --- | --- |
| Triage | 5 minutes | Select one verified issue or one M8 evidence question; record what is currently known. |
| First change | 10–15 minutes | One small correction, reviewed profile row, or reproducible evidence improvement. |
| Second change | 10–15 minutes | A separate useful improvement: limitation analysis, evidence reference, focused regression coverage, or diploma explanation. |
| Verify and hand off | 5–10 minutes | Appropriate checks, clear commit descriptions, and one next action. |

Examples of useful pairs: correct a stale run instruction and clarify its
failure behavior; assess a CSF outcome and separately document its evidence gap;
fix a reproduced defect and add its distinct operator-facing explanation.
For a code defect, keep the implementation and its necessary regression test
together. Choose a second independent task rather than splitting a working fix
artificially.

Do not create empty commits, cosmetic churn, duplicate evidence, altered dates,
or unverified claims to satisfy the cadence. If two useful changes cannot fit,
record the shortfall honestly in the next handoff and reconsider task size or
time allocation. Do not report a missed day as completed or create a catch-up
commit quota that displaces diploma work.

## Maintenance triage

| Priority | Action |
| --- | --- |
| Reproduced security or evidence-integrity regression | Contain exposure and prepare the smallest verified correction; explicitly replan the maintenance budget if it cannot fit. |
| Broken existing workflow or relevant failing test | Reproduce once, fix within the affected component, and run focused checks. |
| M8 profile or diploma evidence gap | Prefer documentation and existing controlled evidence before adding software. |
| New platform capability | Defer with a reason. Authentication redesign, new attack families, distributed queues and compliance automation require separate scope. |

Keep at most one maintenance task and one M8 documentation task active. Use
the existing issue tracker if available, or carry the next action in a local
handoff; this plan does not add a new tracker or reporting service.

## Validation and honest reporting

Review subjects using the [commit message guide](commit-messages.md). Check
wording against the actual diff, keep already clear messages, and propose
improvements without rewriting history as part of routine maintenance.

For documentation, check local links, identifiers, source references and
`git diff --check`. For behavior changes, run the affected tests; broaden only
when the changed boundary warrants it. Separate new checks from the historical
M7 results. Fixture-backed results must stay labeled as such.

A short handoff should state: change, evidence/check actually performed,
remaining uncertainty, next action, and time spent. Commit counts do not prove
reliability, CSF outcome achievement or diploma readiness. No automatic commits,
pushes, tags, reminders or external messages are authorized by this cadence.

## Review checkpoint

After the first five daily sessions, compare actual time spent with the budget,
review the M8 exit criteria, and decide whether to close the documentation slice
or explicitly reduce/replan unfinished work. Do not silently enlarge the scope.
Once M8's evidence package is complete, retain maintenance mode while diploma
preparation remains the main priority.