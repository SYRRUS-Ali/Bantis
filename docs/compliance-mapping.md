# Compliance Mapping: M2 MITRE Techniques to NIST CSF 2.0

## Purpose and source of truth

This document describes every entry in the project's static
[mapping table](data/mitre-nist-csf.json), schema version 1. It covers three
emitted MITRE technique IDs across four M2 scenarios and three contextual
secondary techniques discussed in the [scenario mapping](mitre-mapping.md).
The JSON remains the runtime source of truth; this document is its human-readable
reference. Relationships are manually selected project interpretations, not an
official NIST/MITRE crosswalk or evidence of compliance.

CSF references identify outcomes rather than prescriptive technical controls.
Outcome summaries below are project paraphrases. See the
[official NIST CSF 2.0 Core, Appendix A](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf).
The mapping does not assign implementation status, effectiveness, maturity,
or a compliance percentage.

## Complete lookup table

| MITRE technique | Mapping scope | Related M2 scenarios | CSF 2.0 subcategory | Outcome summary |
| --- | --- | --- | --- | --- |
| `T1195.001` | emitted | `malicious-dependency`, `typosquatting` | `ID.RA-09` | Assess software authenticity and integrity before acquisition or use. |
| `T1195.002` | emitted | `compromised-ci-step` | `PR.PS-01` | Apply configuration management practices. |
| `T1552.001` | emitted | `leaked-secret` | `PR.DS-01` | Protect stored data, including confidentiality and integrity. |
| `T1059` | contextual | `malicious-dependency`, `compromised-ci-step` | `PR.PS-05` | Prevent unauthorized software installation and execution. |
| `T1078` | contextual | `leaked-secret` | `PR.AA-05` | Manage and review access permissions using least privilege and separation of duties. |
| `T1027` | contextual | `typosquatting` | `DE.CM-09` | Monitor software, runtime environments and associated data for adverse events. |

`emitted` means the ID is declared by an M2 scenario and included in its
result telemetry. `contextual` means a conditional secondary attack behavior,
not a technique emitted or independently verified by the current M2 scenarios.
Both scopes describe the mapping's provenance, not a control achievement.

## Relationship rationale and limits

### T1195.001 → ID.RA-09

**Rationale:** Dependency substitution and misleading package names motivate checks of package identity and integrity before installation.

**Limitation:** A failed installation or successful local simulation does not establish package authenticity verification.

**MITRE reference:** [T1195.001](https://attack.mitre.org/techniques/T1195/001/).

### T1195.002 → PR.PS-01

**Rationale:** A modified CI workflow is a configuration-integrity concern; reviewed workflow changes and protected configuration baselines address this scenario.

**Limitation:** The harmless injected marker models a workflow change, not the full range of software supply-chain compromise.

**MITRE reference:** [T1195.002](https://attack.mitre.org/techniques/T1195/002/).

### T1552.001 → PR.DS-01

**Rationale:** Credentials embedded in repository files expose stored sensitive data; restricting exposure and using appropriate secret storage address that risk.

**Limitation:** Finding a synthetic secret is evidence of a scanner exercise, not proof of organization-wide data protection or real credential revocation.

**MITRE reference:** [T1552.001](https://attack.mitre.org/techniques/T1552/001/).

### T1059 → PR.PS-05

**Rationale:** Limiting unauthorized interpreter and script execution is relevant if a malicious dependency or workflow step runs a payload.

**Limitation:** M2 does not emit this secondary technique or demonstrate general script-execution prevention.

**MITRE reference:** [T1059](https://attack.mitre.org/techniques/T1059/).

### T1078 → PR.AA-05

**Rationale:** Constraining permissions limits what an attacker could do with a reused valid account after a credential leak.

**Limitation:** Least privilege limits impact but does not itself detect account misuse; M2 does not authenticate using the synthetic leaked credential.

**MITRE reference:** [T1078](https://attack.mitre.org/techniques/T1078/).

### T1027 → DE.CM-09

**Rationale:** Software and runtime monitoring is relevant when a misleading package also conceals a payload; this is an indirect detection relationship.

**Limitation:** M2 does not emit this secondary technique or test obfuscation analysis; monitoring alone does not guarantee concealed payload detection.

**MITRE reference:** [T1027](https://attack.mitre.org/techniques/T1027/).

## Incident display and Unclassified fallback

An [optional ISO/IEC 27001 layer](iso27001-overlay.md) adds three high-level
references above the CSF outcomes. Its metadata is separate from the NIST
relationships and does not affect coverage calculations or imply certification.

The dashboard enriches each incident from its actual `mitre_techniques` list.
List rows show related CSF IDs; incident details show the outcome summary,
rationale, scope and limitation. Composite incidents can show several
relationships, with repeated technique IDs deduplicated. Secondary techniques
are not inferred automatically from scenario names or from a primary ID.

An unknown technique or an entry without an assigned CSF subcategory produces
an **Unclassified** fallback. Its API entry preserves the original technique
ID, uses `csf_subcategory: null`, `scope: unclassified` and
`outcome_summary: Unclassified`. The separate `unmapped_mitre_techniques` list
identifies techniques needing manual review. No CSF identifier is invented.

Mixed incidents retain known relationships alongside Unclassified entries.
An incident with no technique IDs has an empty mapping list and an explicit
Unclassified UI state. Missing assignments do not interrupt evidence display.
See the [dashboard contract](../dashboard/README.md#incidents-and-ai-analysis).

For example, `[T1195.001, T1552.001, T1195.001, T0000]` produces relationships
for `ID.RA-09` and `PR.DS-01`, plus one Unclassified entry for `T0000`.
`T0000` is an illustrative unknown ID, not a declared M2 technique.

## Boundaries and interpretation

The [M7 Gap Detector coverage endpoint](../gap-detector/README.md#compliance-coverage-endpoint)
uses these emitted-technique mappings to summarize timely detection evidence
per distinct CSF outcome. Its explicitly scoped percentage does not establish
control effectiveness or organizational compliance.

- The four M2 scenarios are the assessment context; `noop` is excluded.
- The detection-engine-only registry-pull rule shares `T1195.002` but is not an additional M2 scenario. Its incident can display the same ID-based relationship; the CI-specific rationale may need separate review for that event.
- A mapped outcome describes a relevant security objective, not a claim that Bantis implements it completely or prevents the technique.
- An incident, a defended scenario, and a configured rule are different evidence types. None alone establishes organizational compliance.
- This lookup does not change rule selection, approvals, severity, incident storage or M3's `/coverage` calculation.
- The [M8 profile](m8-scope.md) still has its own fixed eight-outcome scope. This reference neither expands that assessment nor marks M8 complete.

## Maintenance and verification

When an M2 declaration or contextual relationship changes, inspect the source
and official framework references, manually review the rationale, and update
the JSON, [scenario table](mitre-mapping.md#static-mitre-to-nist-csf-mapping),
and this reference together. Preserve the emitted/contextual distinction.
Restart the dashboard after changing the JSON, because it loads the table at
process startup. No restart is required for a documentation-only correction.

From the repository root, with the existing test environment prepared:

```bash
range/.venv/bin/python -m pytest tests/test_mitre_nist_mapping.py -q
git diff --check
```

The existing checks compare the JSON to M2 declarations and the scenario table.
For this document, additionally compare all six rows and their rationale and
limitation text with the canonical JSON and check links. Automated consistency
checks cannot establish the semantic quality or operational effectiveness of
a selected relationship.