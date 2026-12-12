# M8 Closure: Compliance Mapping and Lab Evidence

## Delivery summary

M8's local implementation and documentation package is delivered for operator
review. It includes a manual MITRE-to-CSF lookup, incident enrichment with an
Unclassified fallback, mapped detection coverage, an optional ISO reference
layer, the eight-outcome [Current/Target Profile](nist-csf-profile.md), three
prioritized evidence actions, and the [diploma summary](m8-diploma-summary.md).

This is a delivery handoff. Operator sign-off is not recorded, and no tag or
release is created by the documentation change. It does not assert NIST
outcome achievement, ISO conformity, production readiness or diploma approval.

| Delivered area | Reference |
| --- | --- |
| Six manual relationships and their limits | [Complete mapping](compliance-mapping.md), [canonical JSON](data/mitre-nist-csf.json) |
| Incident list/detail and safe Unclassified behavior | [Dashboard guide](../dashboard/README.md#incidents-and-ai-analysis) |
| Three-outcome mapped detection coverage | [Gap Detector endpoint](../gap-detector/README.md#compliance-coverage-endpoint) |
| Three optional ISO topic relationships | [Overlay guide](iso27001-overlay.md) |
| Eight selected outcomes, Current/Target intent, owner roles and three actions | [Lab profile](nist-csf-profile.md) |
| Diploma explanation with preserved example provenance | [Summary](m8-diploma-summary.md) |
| Regression evidence and reproduced corrections | [Feature validation](m8-validation.md) |

## Verification and evidence

The prior implementation validation recorded 299 dashboard, 128 Gap Detector,
130 Detection Engine and 33 root integration tests passing, totaling 590.
Desktop/mobile browser checks, including administrator setup, also passed.
Its fixes and fixture boundaries are recorded in the linked validation report.
Those runtime suites are not claimed as newly rerun for this documentation-only
handoff. The inspected code baseline is `ed90e54ef0f7`.

Closure checks validate document links/anchors, all eight profile identifiers
against the scoped set and official Core, the three-action limit, summary
length, static mapping consistency, and `git diff --check`. Exact commands for
runtime reproduction remain in [M8 validation](m8-validation.md#reproduce).

## Release handoff

Proposed annotated tag: **`v1.2.0-compliance-mapping`**, following the existing
local `v1.1.0-purple-team-loop` tag. The README's released version is unchanged
until an actual release is established. There is no remote-state verification
or publication in this task.

After inspecting the profile, summary and intended commit, the operator can
commit and tag the reviewed revision manually. Check the target before tagging:

```bash
git show --stat HEAD
git tag -a v1.2.0-compliance-mapping -m "M8: compliance mapping and lab evidence profile"
```

No tag overwrite or push is part of this handoff. An actual acceptance should
record reviewer identity, reviewed revision, decision and unresolved questions;
none of those should be fabricated from the existence of this document.

## Remaining work

| Area | Position at handoff |
| --- | --- |
| Operator acceptance | Profile and summary are ready to inspect; actual sign-off remains unrecorded. |
| Operational evidence | No complete weekly archive, independent-source correlation proof, deployed authentication validation or full recovery drill is established. The profile records these gaps. |
| Evidence preservation | Test artifacts under `/tmp` are temporary. Retain necessary reports outside the repository before relying on them for a presentation or audit trail. |
| Runtime boundary | Local fixtures and SQLite checks do not establish Postgres/range deployment behavior, live-provider quality or measured operational latency. |
| Security posture | Unauthenticated M3 ingestion, local trust and audit limitations remain documented; the mapping layer does not remediate them. |
| Planning effort | The original time budget was an estimate. Cumulative work time was not measured; no claim is made that expanded runtime work met that estimate. |

Maintain the [daily maintenance policy](maintenance-mode.md) while diploma
preparation remains the priority. Larger remediation needs its own scope.