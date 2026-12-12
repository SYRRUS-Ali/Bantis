# M8 Mini Scope: Basic NIST CSF Evidence Profile

Status: local delivery package complete; operator acceptance and release tagging
remain manual. The implemented features, [Current/Target Profile](nist-csf-profile.md),
three follow-up actions, [diploma summary](m8-diploma-summary.md) and
[closure handoff](m8-closure.md) are available. No operator sign-off or
certification is asserted.

The [feature validation record](m8-validation.md) documents the tested mapping,
coverage and incident-display paths, reproduced corrections, and the remaining
profile/diploma evidence boundary. Its recorded test counts describe that
validation run, not a guarantee about later revisions.

## Objective and boundary

Prepare a small, defensible NIST CSF 2.0 mapping of the existing Bantis lab for
diploma preparation. Work under the [maintenance cadence](maintenance-mode.md):
short daily sessions with two useful commit-sized tasks, while diploma study
remains the main workstream. Runtime feature expansion is outside this slice.

The assessment boundary is one operator's local Bantis supply-chain lab and
its documented M2–M7 workflow. Organization-wide governance, external supplier
assurance and production recovery are outside that boundary. Record them as
limitations rather than inferring achievement from repository code.

CSF 2.0 organizes outcomes under Govern, Identify, Protect, Detect, Respond and
Recover. Its Core supplies outcome references rather than prescribed technical
implementation. This project selects a small subset for its own lab needs; it
is not a NIST-defined minimum baseline. See the
[official CSF 2.0 Core](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf).

Use a Current Profile to describe available evidence and a Target Profile to
state the limited improvements sought for this lab, following
[NIST SP 1301](https://csrc.nist.gov/pubs/sp/1301/final). A target can be a
documented evidence requirement; it is not automatically an implementation
commitment. The
[small-business quick-start guide](https://csrc.nist.gov/pubs/sp/1300/final)
is supplementary reading for a constrained start, not an assertion that Bantis
is an assessed business.

## Fixed deliverables

| Deliverable | Size limit | Acceptance requirement |
| --- | --- | --- |
| `docs/nist-csf-profile.md` | Eight outcome rows plus short context | Each row has ID, local interpretation, Current evidence/status, Target, gap, owner role and verification action. |
| Prioritized action list in the profile | At most three next actions | Each has rationale, owner role, estimate and an observable completion condition. Larger work stays deferred. |
| `docs/m8-diploma-summary.md` | About 600–900 words, one reused architecture diagram if useful | Explain scope, one detection example, one limitation, and how evidence supports the selected outcomes; cite the profile and original sources. |
| Closure note appended to this scope | Short result and remaining-work table | Record actual checks, unresolved gaps and reviewed deliverables. No compliance score or invented evidence. |

The deliverable paths above now exist; use the profile, summary and closure
links at the top of this page. Their completion required no new database schema,
API, dashboard page, model call or dependency. The static mapping, incident enrichment and
mapped coverage API have since been implemented; see the
[current M8 overview](../README.md#m8-basic-nist-csf-mapping-and-evidence).
Reuse
the [Purple Team architecture](purple-team-loop.md),
[quality assessment](rule-quality-review.md) and
[verified integration finding](integration-findings.md).

## Selected outcomes and evidence candidates

The separate [static MITRE-to-CSF lookup](mitre-mapping.md#static-mitre-to-nist-csf-mapping)
relates M2's declared and contextual techniques to selected outcomes. It supplies
threat context only; it neither expands this eight-outcome profile nor assigns
achievement ratings.

The IDs below come from the official Core. Local interpretations are project
paraphrases. Evidence links are starting points to inspect, not completed
Current Profile ratings or proof of the full outcome.

| Function / selected ID | Local question | Evidence candidate | Important boundary |
| --- | --- | --- | --- |
| Govern / `GV.RM-01` | Are lab risk objectives and constraints explicit? | [Threat model](threat-model.md), this scope | A project objective is not stakeholder agreement across an organization. |
| Identify / `ID.AM-02` | Can the operator identify the lab software and services? | [Root component inventory](../README.md#what-is-included) | A README is not a verified inventory of a running host. |
| Identify / `ID.AM-03` | Are intended data flows and external boundaries described? | [Loop architecture](purple-team-loop.md#architecture), [threat boundaries](threat-model.md#trust-boundaries) | Diagrams do not prove deployed traffic follows them. |
| Protect / `PR.AA-03` | Which lab interfaces authenticate callers, and which do not? | [Security boundaries](../README.md#security-boundaries-and-limitations), [controller guarantees](response-controller-security.md) | M3 event ingestion lacks authentication; do not mark authentication achieved across the lab. |
| Detect / `DE.AE-03` | What does the available correlation evidence actually combine? | [Correlation design](correlation-design.md), [M7 verification](m7-closure.md#verification-at-closure) | Multiple scenario events can share one producer; that alone does not establish correlation across multiple independent sources. |
| Respond / `RS.MA-02` | How are findings validated and triaged? | [Operator ownership](purple-team-loop.md#expected-response-and-ownership), [review examples](rule-quality-review.md) | A documented workflow and test examples do not prove a completed operational triage drill. |
| Recover / `RC.RP-03` | Is restoration material checked before use? | [Controller design](response-controller-design.md), [M5 limitations](m5-closure.md#known-limitations) | Action rollback snapshots are not demonstrated backup integrity for the whole lab. |
| Recover / `RC.RP-05` | What evidence would confirm restored service integrity and normal operation? | [Root verification guide](../README.md#verification), [M7 deployment gaps](m7-closure.md#known-limitations-and-follow-up) | Unit tests and action compensation are not an end-to-end service recovery exercise. |

Use project-local status labels: `documented-only`, `tested-in-lab`,
`not-demonstrated`, or `out-of-scope`, with a reason. These labels are not NIST
ratings. Keep code, controlled tests and operational observations separate.
For the Current Profile, note the inspected revision and evidence origin;
record test commands and results only when actually run. Leave an unknown
unknown instead of borrowing a historical count as a current measurement.

## Time budget and work sequence

Initial assumption: five daily sessions of at most 45 minutes, plus one
30-minute closeout review, totaling at most 4 hours 15 minutes. These are
planning estimates, not a schedule or a deadline supplied by the diploma
program. If a session overruns, defer scope before extending the study budget.

| Session | First useful change | Second useful change |
| --- | --- | --- |
| 1 | Establish the eight-row profile structure and assessment boundary | Inspect Govern/Identify evidence and record uncertainties |
| 2 | Inspect Protect/Detect evidence and separate configured from observed behavior | Document authentication and independent-source limitations |
| 3 | Inspect Respond/Recover evidence | Select up to three actions based on the largest relevant evidence gaps |
| 4 | Draft the diploma explanation with one existing loop example | Review the example's provenance, limitations and source citations |
| 5 | Validate profile IDs, links and appropriate existing evidence | Record M8 closeout or an explicit incomplete handoff; update the diploma summary |

Keep coherent changes together. The two daily changes must each add useful
information; they are not permission to split a correction from its required
test or manufacture commits. The profile can honestly finish with several
`not-demonstrated` outcomes if the missing evidence and next actions are clear.

## Exclusions and change control

No exhaustive Core/subcategory mapping, CSF maturity percentage, certification
claim, organization-wide audit, tier assessment, automated compliance engine,
NIST dashboard, additional attack family or live-provider scoring is included.
No production authentication redesign, distributed rate limiter, Postgres
certification or full backup/restore implementation fits this budget.

Existing security defects still receive maintenance triage. A newly reproduced
urgent issue triggers an explicit plan adjustment, not a silent M8 expansion.
Larger improvements go into the action list with a reason and separate scope.

## Definition of done

- All eight IDs are checked against the official Core and appear once in the profile.
- Each row distinguishes Current evidence from Target intent and names a next verification action and owner role.
- At most three prioritized actions fit the stated planning boundary or are explicitly deferred.
- Evidence links resolve, source citations support the claims, and sensitive logs/credentials are excluded.
- The diploma summary explains one genuine loop example without presenting fixtures as production evidence.
- Documentation checks pass; any behavior fix has its own relevant tests and recorded results.
- An operator reviews the profile and summary. Actual operator approval is recorded only when provided.

Do not infer operator acceptance from document completion or commit counts.
The original mini scope had no release step; the requested closure handoff now
proposes a manual tag without creating or publishing it.

## Closure handoff

| Exit item | Delivery result |
| --- | --- |
| Eight-outcome profile and three actions | Delivered with local statuses, evidence limits, owner roles and verification actions; no organizational achievement rating. |
| Diploma summary | Delivered within the scoped length with a real loop output example explicitly labeled as synthetic integration evidence. |
| Runtime verification | Recorded in the feature validation report; not newly rerun for the documentation-only handoff. |
| Documentation verification | Links, identifiers, mapping consistency, summary length and whitespace checked for the closure package. |
| Operator review | Pending actual acceptance; no reviewer identity or decision fabricated. |
| Tag and publication | Proposed in the closure guide; left for manual execution on the reviewed commit. |