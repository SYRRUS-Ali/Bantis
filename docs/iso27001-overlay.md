# Optional ISO/IEC 27001 Reference Layer

## Purpose and boundary

This is a small, project-authored reference layer above the existing NIST CSF
2.0 lookup. It relates three CSF outcomes to selected ISO/IEC 27001:2022 Annex A
control topics. It does not assess an information security management system,
establish control applicability, or claim conformity or certification.

The [official ISO standard page](https://www.iso.org/standard/27001) identifies
the edition. ISO/IEC 27002 provides supporting control guidance; the
[ISO/IEC JTC 1/SC 27 Journal](https://committee.iso.org/files/live/sites/jtc1sc27/files/resources/Journal%202025.pdf)
discusses the referenced topics: ICT supply-chain security on journal page 6,
configuration management on page 22, and data leakage prevention on page 23.
These sources support the topics, not this project's cross-framework choices.
Titles below are short labels; no standard's requirements text is reproduced.

## High-level relationships

| NIST CSF outcome | ISO/IEC 27001:2022 Annex A reference | Short topic | Interpretation limit |
| --- | --- | --- | --- |
| `ID.RA-09` | `A.5.21` | ICT supply-chain security | Package authenticity checks are only a technical input to wider supplier and supply-chain risk management. |
| `PR.PS-01` | `A.8.9` | Configuration management | A reviewed CI workflow baseline is only a narrow part of managing platform configurations. |
| `PR.DS-01` | `A.8.12` | Data leakage prevention | A synthetic secret scan does not establish leakage prevention across systems and transfer channels. |

The relationships are deliberately partial and non-exclusive. Context-only CSF
outcomes currently have no ISO entry. An absent ISO relationship is not a
finding of nonconformity and does not remove or downgrade a NIST relationship.
There is no ISO coverage percentage, applicability decision, audit or score.
The existing NIST detection-coverage numerator and denominator are unchanged.

## Data and incident display

The canonical [mapping JSON](data/mitre-nist-csf.json) contains an optional
`iso27001_overlay` section, keyed by CSF subcategory rather than MITRE ID.
Its metadata states the edition and project-authored mapping kind. Each row
has `annex_a_control`, a short `title`, and a `rationale`.

The authenticated dashboard list and detail APIs expose `iso27001_controls`.
They derive entries from the incident's mapped CSF outcomes and deduplicate
shared CSF outcomes. Unknown techniques and Unclassified CSF entries produce
no ISO relationship. Upstream-supplied ISO fields cannot override this lookup.
Incident details show available entries in a collapsed **Optional ISO/IEC
27001:2022 references** section. Expand it to inspect the relationship and its
rationale. No ISO section appears when the incident has no matching entry.

The overlay is optional metadata, not an operational dependency. Omitting the
section or its mappings yields an empty ISO list, while existing NIST and
incident behavior continues. Unsupported overlay metadata and incomplete rows
are skipped. To remove a relationship, omit that row; to disable the layer,
omit `iso27001_overlay`. Restart the dashboard after editing its startup-loaded
JSON. This does not disable the underlying CSF mapping or existing rules.

## Verification and scope

From the repository root with the existing test environment:

```bash
range/.venv/bin/python -m pytest tests/test_mitre_nist_mapping.py dashboard/tests/test_dashboard.py -q
node --check dashboard/bantis_dashboard/static/app.js
git diff --check
```

Static checks keep the table consistent with the JSON. API checks cover
composites, duplicate techniques, missing and malformed optional metadata,
unknown techniques, and preservation of NIST results. Browser smoke checks
exercise the disclosure and the absence of ISO entries for an unknown-only
incident. These are application checks, not an ISO assessment. This addition
does not complete the separate M8 Current/Target Profile or diploma summary.