# Bantis Lab: Selected NIST CSF Current and Target Profile

## Assessment context

This is the eight-outcome lab profile specified by [M8](m8-scope.md). The
inspected code baseline is `ed90e54ef0f7`; this handoff adds documentation.
The boundary is one operator's local supply-chain lab, its instrumented M2
scenarios and M3–M8 evidence path. It is not an organizational assessment.
Operator acceptance of this profile has not been recorded.

Outcome identifiers were checked against the
[CSF 2.0 Core, Appendix A](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf).
Current/Target separation follows [NIST SP 1301](https://csrc.nist.gov/pubs/sp/1301/final).
Local interpretations below are paraphrases. The status labels describe the
available project evidence, not NIST ratings or achievement scores.
`tested-in-lab` applies only to the explicitly identified test boundary.

The [M8 validation record](m8-validation.md) reports 590 passing tests and local
browser checks from the prior implementation validation. Those suites are not
claimed as newly rerun for this documentation handoff. Fixture evidence, written
procedures and observations from a real deployment remain distinct.

## Selected profile

| Outcome | Local interpretation | Current status and evidence | Target for this lab | Gap | Owner role | Next verification action |
| --- | --- | --- | --- | --- | --- | --- |
| `GV.RM-01` | State risk objectives and obtain agreement. | `documented-only`: [threat model](threat-model.md) defines supply-chain scope and trust assumptions. | Operator records accepted objectives, exclusions and maintenance constraints. | Documentation does not establish stakeholder agreement. | Lab owner | Review the boundary and record an actual acceptance or requested changes under action 1. |
| `ID.AM-02` | Identify managed software and services. | `documented-only`: [component inventory](../README.md#what-is-included) names the platform components. | A revisioned inventory identifies the services selected for the local exercise. | No inspected running-host inventory is attached. | Lab operator | Compare intended components with the chosen deployment and mark anything not inspected under action 1. |
| `ID.AM-03` | Describe authorized communications and data flows. | `documented-only`: [loop architecture](purple-team-loop.md#architecture) and [trust boundaries](threat-model.md#trust-boundaries) describe intended flows. | Preserve a reviewed diagram and a record of enabled external paths. | The diagram does not prove deployed traffic matches it. | Lab operator | Check configured endpoints, optional provider/Telegram settings and loopback bindings under action 1. |
| `PR.AA-03` | Identify where caller authentication is enforced. | `tested-in-lab`: selected dashboard/controller boundaries have [local tests](m8-validation.md); [ingestion remains unauthenticated](../README.md#security-boundaries-and-limitations). | Describe authenticated interfaces and explicitly restrict the remaining trusted-local interfaces. | Authentication across all lab interfaces is not demonstrated. | Platform maintainer | Record the boundary and negative-test evidence under action 1; defer producer authentication redesign. |
| `DE.AE-03` | Establish what independent information sources correlation combines. | `not-demonstrated`: [correlation tests](../detection-engine/tests/test_correlation.py) cover grouping, but paired attack-sim events can share one producer. | Distinguish multi-event grouping from independently sourced correlation evidence. | Multiple scenarios are not proof of multiple independent sources. | Detection operator | Inspect source identities in a retained exercise and document the result under action 2; do not invent a second source. |
| `RS.MA-02` | Validate and triage findings before choosing remediation. | `documented-only`: [operator workflow](purple-team-loop.md#expected-response-and-ownership) and [test-generated rule review](rule-quality-review.md) show the method. | Preserve one operator-reviewed exercise record with evidence and a justified disposition. | No complete operational weekly archive or actual review decision is supplied. | Detection operator | Review the stored-event versus lost-event examples and request missing operational evidence under action 2. |
| `RC.RP-03` | Check restoration material before use. | `not-demonstrated`: [controller snapshots](response-controller-design.md#rollback) support action compensation, with [documented limits](m5-closure.md#known-limitations). | Define which lab state requires backup and how its integrity will be checked before restoration. | No full-lab backup-integrity exercise is evidenced. | Recovery operator | Write the scoped checklist and prerequisites under action 3; defer the deployment drill explicitly. |
| `RC.RP-05` | Verify restored service integrity and normal operation. | `not-demonstrated`: [verification procedures](../README.md#verification) exist, but tests are not an end-to-end recovery exercise. | Define post-restore service, event-ingestion and incident-membership checks. | Successful unit tests or one reversed action do not prove lab recovery. | Recovery operator | Add observable recovery checks and failure criteria to action 3's checklist. |

## Prioritized follow-up actions

These are proposed role assignments, not claims that a named operator has
accepted work. Estimates cover evidence preparation, not major implementation.

| Priority | Action and rationale | Owner role | Estimate | Observable completion condition |
| --- | --- | --- | --- | --- |
| 1 | Review lab scope, inventory and authentication boundaries first: the meaning of all later evidence depends on the assessed environment. | Lab owner with platform maintainer | 45 minutes | A revisioned record identifies inspected services/endpoints, uninspected assumptions, unauthenticated interfaces, and an actual operator acceptance or open questions. Authentication redesign remains separately scoped. |
| 2 | Review one exercise's event IDs, source identities and triage decision: distinguish real coverage evidence from lost telemetry and same-producer grouping. | Detection operator | 45 minutes | An evidence index records producer/stored/incident membership, deadline, source independence or its absence, and a reasoned disposition. If operational evidence is unavailable, record that limitation; do not mark the outcome achieved. |
| 3 | Prepare a small recovery verification checklist: recovery is the largest unevidenced function in this slice. | Recovery operator | 30 minutes for the checklist; deployment drill deferred to separate scope | The checklist identifies backup assets, integrity checks, restore order and post-restore assertions. Any drill needs a disposable target, backup material, separate estimate and authorization; no recovery claim is made before it runs. |

## Interpretation and handoff

The three mapped detection outcomes and optional ISO references are separate
from this eight-row profile. Their presence does not change these evidence
statuses. There is no aggregate compliance percentage or tier assignment here.
Targets are bounded evidence objectives, not assurances of full outcome coverage.
Reassess a row only when its own evidence changes. The [closure](m8-closure.md)
records delivery and the remaining operator acceptance/release steps.