# M8 Diploma Summary: Connecting Lab Evidence to Security Outcomes

## Purpose and assessment boundary

Bantis is a local supply-chain security lab that connects controlled attack
scenarios, structured events, incident correlation and operator review. M8 adds
a small standards-oriented explanation layer to that existing pipeline. The
aim is to make the evidence easier to discuss in a diploma presentation while
preserving the difference between implemented software, observed behavior and
organizational security outcomes. The [selected profile](nist-csf-profile.md)
defines the assessment boundary and its remaining evidence gaps.

The boundary is one operator's instrumented lab. It does not include a whole
organization, its suppliers, or a production recovery program. NIST CSF 2.0
provides outcome references that can be tailored to such a boundary; it does
not prescribe a particular implementation. The profile uses eight selected
outcomes across the six functions, with separate Current evidence and Target
intent. This follows the structure described in the
[official Core](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf) and
[NIST's profile guide](https://csrc.nist.gov/pubs/sp/1301/final).

## Architecture and implemented contribution

The [Purple Team architecture](purple-team-loop.md#architecture) starts with M2
scenario results. Producer history is saved independently from HTTP forwarding
to M3. M3 persists events, creates incidents and records contributing event IDs.
The Gap Detector compares that membership with producer history at a declared
deadline. It can therefore identify an unmatched run even when its forwarding
event never reached the incident store. Inactive rule drafts enter a review
queue with bounded daily admission; an operator must investigate and approve
a supported definition before M3 uses it.

M8's [manual mapping](compliance-mapping.md) connects three emitted MITRE
technique IDs, covering four M2 scenarios, to selected CSF outcomes. Three
additional technique references are contextual rather than emitted. The JSON
table records the rationale and limitation of each relationship. The incident
interface presents related outcomes automatically, and an absent or malformed
row produces Unclassified rather than breaking access to incident evidence.
An optional, collapsed ISO/IEC 27001 reference section adds three high-level
topic relationships without changing the NIST metric or making an audit claim.

## A concrete example and its limits

The retained [rule quality review](rule-quality-review.md) provides two useful
examples from an integration test. A successful isolated typosquatting event
was present in M3 storage, but no incident referenced it at observation. A
single-event fallback was therefore a plausible coverage improvement. Its
selector targeted the scenario envelope and accepted both successful and
defended outcomes while excluding invalid exercise errors. It still needed
noise evaluation and confidence calibration before operational approval.

The same run also recorded a compromised-CI event in producer history but
deliberately omitted its ingestion request. The loop proposed a rule, yet the
correct first repair was forwarding: a correlation rule cannot match an event
that never arrived. The distinction shows why a draft must be reviewed against
pipeline evidence. These are preserved outputs of the actual loop on synthetic
inputs, not reports of production attacks or proof of a completed weekly review.

## Measurement and validation

M8 reports mapped detection coverage as the proportion of distinct mapped
CSF outcomes associated with timely detected M2 runs. The current denominator
contains three outcomes. Dependency and typosquatting share one outcome, so
repeated runs cannot inflate that count. Late detections, pending runs, invalid
exercises and gaps do not contribute. A missing required mapping makes the
percentage unavailable. This remains a narrowly scoped detection-evidence
summary, not a percentage of organizational compliance.

The [implementation validation](m8-validation.md) records 590 passing component
and integration tests, plus browser checks using disposable services. It also
documents corrected serialization and administrator-locking defects. That is
evidence for application behavior within those fixtures. It is not a fresh
measurement for this documentation handoff, a remote CI result, a deployment
latency benchmark, or proof that a real organization has achieved the mapped
outcomes. Recovery and independent-source correlation remain particularly
important evidence gaps in the profile.

## Handoff and diploma use

The profile contains three bounded follow-up actions: confirm the lab boundary
and authentication assumptions, review one exercise's provenance and triage,
and prepare a recovery verification checklist. A deployment recovery drill and
authentication redesign need separate scope. This preserves maintenance time
for diploma preparation while keeping uncertainty visible. The closing claim
is delivery of an explained, test-backed lab capability and an honest evidence
profile. Operator acceptance, submission decisions and release tagging remain
explicit handoff steps in the [M8 closure](m8-closure.md).