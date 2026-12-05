# Verified integration findings

## Evidence scope

This record describes defects reproduced locally during integration review.
It does not establish an exhaustive weekly incident history: no operational
weekly archive was available. Regression fixtures and HTTP integration checks
are evidence of application behavior, not a deployed-range exercise.

## Approved fallbacks bypassed burst settling

Trigger: enable a single-event typosquatting rule and run scheduled correlation
immediately after an event arrives. Before the fix, the approved fallback
claimed that event immediately, even though the higher-priority burst rule was
waiting for its quiet period. A second event arriving within the source window
could no longer form a burst with the claimed event. Batch-only priority checks
passed because complete batches never wait for settling.

Reproduction: the new growing-burst and isolated-fallback tests both failed
before the implementation change. One failure occurred on the arrival pass;
the other showed a singleton being claimed at 59 seconds rather than waiting
until the 60-second boundary.

Fix: share source-cluster construction between burst detection and approved
fallback admission. During scheduled passes, withhold fallback claims for
unsettled clusters, including singletons. Measure quiet time from server
`received_at`, not a producer's potentially old or future timestamp. At
settlement, the existing burst rule runs first. An isolated event can then
reach its approved fallback. The existing 600-second maximum burst hold,
300-second composite partner hold, composite priority, and complete-batch
behavior remain in force. Event-claim persistence still prevents duplicates.

Integration fixture adjustment: the HTTP activation test previously relied on
immediate singleton activation despite a recent server receipt time. It now
explicitly ages only that isolated test event's receipt time before approval.
This is controlled fixture setup to avoid a one-minute sleep, not evidence of
real elapsed detection latency. No production event timestamps are modified.

Practical effect: approving a rule can now add up to the normal quiet-period
delay for an isolated event. Continuing traffic can extend that delay to the
maximum hold. Operators should retain the documented settling allowance in
gap-check deadlines rather than interpreting a pre-settlement miss as failure.

## Validation

From the repository root with component dependencies installed:

```bash
(cd detection-engine && ../range/.venv/bin/python -m pytest tests -q)
(cd gap-detector && ../range/.venv/bin/python -m pytest tests -q)
range/.venv/bin/python -m pytest tests/test_e2e_composite_incident.py -q
git diff --check
```

The deterministic regression checks cover the quiet-period boundary and a
cluster whose latest arrival extends settling. Existing suites cover composite
priority, maximum hold, storage claims, scheduler execution, and HTTP rule
activation. These checks do not measure production false positives or prove
that no other integration defects exist.