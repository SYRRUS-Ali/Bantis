# Generated rule quality review

## Scope and completion

This report assesses retained examples individually; it is not a completed
inventory of an operational week's proposals.

The repository and known temporary evidence locations contained test queues.
No operational weekly archive was identified. The operator must supply its
queue/evidence location before completeness can be established. Do not use
file modification times or embedded example-event dates to select a week:
use the queue's `created_at`, with explicit timezone boundaries.

Two distinct proposals were recovered from the retained integration run at
`/tmp/pytest-of-ali/pytest-5/test_saved_producer_log_compar0`. Its offline
`drafts.json` is a regeneration of the same two proposals, not two additional
rules. Unit-test fixtures and intentionally malformed registry entries are
not operational proposals. Fresh reruns must be recorded separately from
the original week's inventory.

The [preserved snapshot](evidence/rule-review/integration-proposals.json)
contains exact drafts, content hashes, run states, and queue statuses.
Observation and queue timestamps are omitted; this excerpt cannot establish
a weekly inventory or reconstruct deadline calculations. These are genuine outputs of the loop on synthetic integration
events, not examples from production or real attacks. Queue `approved`
statuses were set by the integration test; they are not human sign-off for
deployment. This assessment changes no queue decisions or active rules.

## Individual assessments

| Proposal | Evidence and assessment | Disposition |
| --- | --- | --- |
| `scenario-typosquatting-single-event-v1` | `gap:isolated`, event `isolated`, attacker outcome `success`; event was stored, scheduler formed the unrelated dependency/secret composite, and no incident referenced the isolated event at observation. A single-event fallback addresses the demonstrated coverage limitation. | Suitable for further lab validation; defer activation pending noise evaluation and confidence calibration. |
| `scenario-compromised-ci-step-single-event-v1` | `gap:lost`, event `lost`, attacker outcome `success`; producer history exists but the test deliberately omits HTTP ingestion. The event is absent from storage. A downstream selector cannot match a missing event. | Reject as remediation for this specific gap; repair forwarding and replay first. This is not a claim that standalone CI coverage is unnecessary. |

### Typosquatting: useful fallback, limited evidence

Proposal content hash:
`0d138be2cb157f6cfee481d99490176c25470b77df296a03ff488109fee98f24`.

Actual generated selector:

```json
{
  "source": "attack-sim",
  "event_type": "attack_scenario_run",
  "details.scenario": "typosquatting",
  "details.status": ["success", "failure"]
}
```

Its correlation is single-event, grouped by `event_id`, with `min_events: 1`
and `window_seconds: 0`. Incident membership references the matched event,
not the literal original ID. The technique is `T1195.001`. The draft proposes
high severity for success and medium for defended failure; confidence is
unset. Those are review inputs, not calibrated findings.

Quality judgment: the selector is appropriately scoped to lab telemetry and
generalizes to fresh IDs without requiring optional scanner fields. It
excludes `error`, ordinary requests, other producers, and unrelated scenario
names. Both defended and successful lab runs match deliberately; legitimate
operator replays also create findings. That noise must be accepted explicitly
or addressed through exercise policy before activation. It detects scenario
result records, not arbitrary malicious packages.

The retained integration test subsequently approves a test rule and obtains
`scenario-typosquatting` for `isolated`, demonstrating mechanical integration.
That later incident does not erase the original gap or constitute a fresh-ID
operational retest. Before approval, replay fresh successful and defended
events, run benign negative cases, inspect scoring, and verify deduplication
and existing burst/composite priority.

### Compromised CI: well-formed rule, wrong remediation

Proposal content hash:
`f350148b4881e8c18a103ac3384dd2a32a97c205209f7c91aa7082a1d878bc32`.

The generated selector has the same envelope constraints as above, with
`details.scenario: compromised-ci-step`; its technique is `T1195.002` and
its evidence references `gap:lost`. Its syntax and outcome exclusions are
appropriate, but evidence relevance fails: the earliest failed boundary is
forwarding, before correlation. The automatic drafting mechanism compares
history with incident membership; it does not independently prove storage
or scheduler health before suggesting a rule.

Repair/verification: restore forwarding, verify HTTP acceptance and persisted
membership of a fresh event ID, run correlation through the declared cutoff,
then reassess whether a standalone-rule gap remains. Do not approve this
proposal merely to increase `/coverage`. If a separate ingested CI run still
misses, retain its new evidence and review that proposal independently.

## Review method and remaining work

Assess evidence relevance before selector quality. For every proposal check
its exact content hash, source run IDs, outcome, declared deadline, HTTP
acceptance, storage, completed correlation, and persisted incident membership.
Then inspect field constraints, success/failure handling, error exclusions,
benign replay noise, severity/confidence, grouped-rule priority, and event-claim
deduplication. Passing embedded selector examples alone cannot establish
remediation quality or a production false-positive rate.

Once the operational archive is supplied, enumerate every proposal created
in the operator-selected review window, including pending, approved, and rejected records.
Deduplicate copies by full proposal hash, retain changed-content proposals
separately, and attach one reasoned disposition per proposal. Cross-check
missing/rotated queues and external evidence sources before claiming a full
weekly review. An operator must confirm decisions and scoring before any
activation; this document records recommendations rather than impersonating
a human reviewer.

## Reproduction

From the repository root:

```bash
python3 -m venv range/.venv
range/.venv/bin/python -m pip install -r detection-engine/requirements.txt -r attack-sim/requirements.txt httpx
(cd gap-detector && ../range/.venv/bin/python -m pytest tests/test_detection_integration.py tests/test_suggester.py -q)
```

These tests exercise the selector contract and the storage-versus-telemetry
distinction. They generate new test proposals; timestamps and hashes can
differ from the preserved run. They do not validate the unavailable weekly
operational archive. No application service is needed to read this report.