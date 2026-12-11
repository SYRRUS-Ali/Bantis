# MITRE ATT&CK Mapping

This maps the supply-chain attack scenarios implemented for the attack
simulation milestone (M2) to MITRE ATT&CK Enterprise techniques. This gives
each scenario a recognized reference point instead of an ad-hoc label, and
provides the primary technique IDs emitted by the current scenario classes.
Secondary techniques below remain conditional context, not emitted M2 tags.

## Scenario 1 — Malicious Dependency Injection
An unsigned or malicious package is added to the project's dependencies.

- **Primary:** T1195.001 — Supply Chain Compromise: Compromise Software
  Dependencies and Development Tools *(Initial Access)*
- **Secondary:** T1059 — Command and Scripting Interpreter *(Execution)* —
  once the malicious package's install/build script runs.

## Scenario 2 — Leaked Secret Exploitation
A commit exposes a credential or API key that could be used by an attacker.

- **Primary:** T1552.001 — Unsecured Credentials: Credentials In Files
  *(Credential Access)*
- **Secondary:** T1078 — Valid Accounts *(Persistence / Initial Access)* —
  if the leaked credential is later used to authenticate.

## Scenario 3 — Compromised CI Step
A malicious step is injected into a CI/CD workflow definition.

- **Primary:** T1195.002 — Supply Chain Compromise: Compromise Software
  Supply Chain *(Initial Access)*
- **Secondary:** T1059 — Command and Scripting Interpreter *(Execution)*

## Scenario 4 — Typosquatted Package
A package with a name similar to a legitimate one is installed by mistake.

- **Primary:** T1195.001 — Supply Chain Compromise: Compromise Software
  Dependencies and Development Tools *(Initial Access)*
- **Secondary:** T1027 — Obfuscated Files or Information *(Defense Evasion)*
  — if the malicious payload is hidden inside the package.

## Summary Table

| Scenario | Primary Technique | Tactic |
|---|---|---|
| Malicious dependency injection | T1195.001 | Initial Access |
| Leaked secret exploitation | T1552.001 | Credential Access |
| Compromised CI step | T1195.002 | Initial Access |
| Typosquatted package | T1195.001 | Initial Access |

## Detection-engine-only rule — Untrusted Registry Pull
Not an attack-sim scenario (no `attack-sim` code produces this event) —
a Detection Engine correlation rule over a `container_image_pull` event
(`docs/event-schema.md`), covering the fourth attacker capability listed
in `docs/threat-model.md`: causing an unverified/untrusted image to be
pulled during a build.

- **Primary:** T1195.002 — Supply Chain Compromise: Compromise Software
  Supply Chain *(Initial Access)* — same technique as Compromised CI
  Step, since an untrusted image pulled into the build is the same
  build-infrastructure-compromise shape, just a different vector.

## Static MITRE to NIST CSF mapping

The [complete compliance mapping reference](compliance-mapping.md) documents
all six relationships, their rationales and limits, and incident fallback behavior.

The canonical, machine-readable mapping is
[`data/mitre-nist-csf.json`](data/mitre-nist-csf.json). It is a manually authored
project lookup, with one selected CSF 2.0 subcategory, rationale, scope and
limitation per technique. The terms "control" and "mapping" here refer to a
related CSF outcome; they do not mean a prescriptive implementation or a
NIST/MITRE-endorsed crosswalk.

| MITRE technique | M2 scope | Related CSF 2.0 outcome | Local relationship |
| --- | --- | --- | --- |
| `T1195.001` | Emitted: malicious dependency and typosquatting | `ID.RA-09` | Verify package identity and integrity before use. |
| `T1195.002` | Emitted: compromised CI step | `PR.PS-01` | Manage and review workflow configuration changes. |
| `T1552.001` | Emitted: leaked secret | `PR.DS-01` | Protect credentials stored in files against exposure. |
| `T1059` | Context only: dependency or CI payload execution | `PR.PS-05` | Restrict unauthorized script/software execution. |
| `T1078` | Context only: reuse of a leaked credential | `PR.AA-05` | Limit account privileges and resulting impact. |
| `T1027` | Context only: concealed typosquatted payload | `DE.CM-09` | Inspect software/runtime activity; relationship is indirect. |

The three emitted IDs cover all four M2 scenario declarations. Context rows
cover the secondary IDs already discussed above; they do not add scenarios or
claim these techniques were exercised. `noop` and the detection-engine-only
registry-pull rule are outside this M2 inventory. The latter shares an ID but
does not expand the scope of this scenario-specific mapping.

CSF IDs and the paraphrased outcome descriptions were checked against the
[official CSF 2.0 Core, Appendix A](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf).
The JSON includes a primary MITRE reference for every row. These are selected
relationships, not an exhaustive or exclusive set of possible mitigations.
The mapping makes no statement about implemented controls, effectiveness,
incident detection or compliance, and does not alter `/coverage` or runtime
rule selection. The [dashboard incident view](../dashboard/README.md#incidents-and-ai-analysis)
uses this lookup to display related outcomes automatically from each incident's
MITRE IDs, including explicit unknown-technique and contextual states.

This small reference complements the [M8 profile scope](m8-scope.md) without
adding these outcomes to its fixed eight-row assessment. Mapping a threat to
an outcome and assessing that outcome require different evidence.

### Updating and checking the table

When scenario declarations or their documented secondary context change,
review the related CSF outcome and rationale manually, update the JSON and
table together, then run from the repository root:

```bash
range/.venv/bin/python -m pytest tests/test_mitre_nist_mapping.py -q
git diff --check
```

The checks parse declarations without executing scenarios, require exact
emitted-technique coverage, and prevent drift between this table and the JSON.
They do not automatically decide whether a semantic relationship is appropriate.

## Notes
This mapping covers v1 scope (supply chain layer) only. A second mapping
will be added if/when a network/host attack layer is introduced later.