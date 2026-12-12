# M8 Feature Validation

## Scope and completion

This record covers implemented M8 mapping and presentation features: the
static MITRE-to-CSF table, Unclassified fallback, mapped detection coverage,
and optional ISO references. It also exercises their existing M3/M7 and
dashboard integration boundaries. At that validation point, the profile and
diploma summary were still absent. They are now supplied by the separate
[closure handoff](m8-closure.md); this historical validation record does not
establish operator acceptance or organizational compliance.

## Reproduced issues and corrections

### Malformed CSF rows broke incident serialization

The previous fallback handled missing assignments but assumed a present row
was a dictionary containing usable display fields. Locally supplied string/list
rows and invalid subcategory values caused incident API serialization to raise
instead of returning Unclassified. Four new API cases failed before the fix.

The dashboard now uses one row-validation helper for displayed CSF relationships
and the unmapped-technique list. It checks row type, required text, identifier
syntax and mapping scope. Malformed rows use the existing Unclassified response
and cannot produce an ISO relationship. List/detail and evidence access remain
available. This validates safe presentation, not the semantic correctness of
every syntactically valid CSF identifier.

### Administrator creation held the writer lock during hashing

The initial full dashboard run reported an administrator-creation concurrency
failure. Inspection showed that password hashing ran while SQLite's writer
transaction was reserved, making another store wait through expensive work.
A deterministic lock-probe regression also failed before the correction.

Hashing now runs before the write transaction. An early account check avoids
unnecessary password work for an existing account; the authoritative account
check and insert still execute together under `BEGIN IMMEDIATE`. The singleton
constraint and password-work semaphore remain in place. Focused tests verify
both the absence of the writer lock during hashing and one winning creator.

## Verification

The full component suites run separately to preserve import and database
boundaries. Root integration and browser checks use disposable local services.
JUnit outputs are stored under `/tmp/bantis-m8-*.xml`, outside the repository.
These temporary paths are evidence from this run, not durable release artifacts.

The initial run had 292 passing cases and one administrator concurrency failure.
Its result is retained in `/tmp/bantis-m8-dashboard.xml`; final dashboard
results are recorded separately in `/tmp/bantis-m8-dashboard-final.xml`.

| Final component check | Result | Evidence |
| --- | --- | --- |
| Dashboard suite | 299 passed | `/tmp/bantis-m8-dashboard-final.xml` |
| Gap Detector suite | 128 passed | `/tmp/bantis-m8-gap.xml` |
| Detection Engine suite | 130 passed | `/tmp/bantis-m8-detection.xml` |
| Root integration suite | 33 passed | `/tmp/bantis-m8-integration-final.xml` |

The root suite also passed 33 cases before the corrections in
`/tmp/bantis-m8-integration.xml`; the table records the post-fix rerun.
Both ordinary and administrator-setup
browser smoke runs passed, including desktop/mobile M8 views. Targeted lint,
JavaScript syntax and `git diff --check` passed.

The checked paths cover all six static mappings, optional ISO lookup integrity,
composite/deduplicated/unknown techniques, report chronology, outcome denominators,
late and invalid runs, missing mappings/reports, queue admission, pending API,
live incident/evidence reads, approval activation and existing response bridges.
Browser checks cover desktop/mobile disclosure, Unclassified behavior and the
existing investigation flow. JavaScript syntax, targeted unused-import/local
checks, and 80 local links/anchors across seven M8-related guides were checked.

### Reproduce

Use the prepared environment described in the
[integration guide](../tests/README.md) and
[dashboard verification guide](../dashboard/README.md#verify). From the repository
root, with component dependencies installed and loopback listeners permitted:

```bash
(cd detection-engine && ../range/.venv/bin/python -m pytest tests -q)
(cd gap-detector && ../range/.venv/bin/python -m pytest tests -q)
range/.venv/bin/python -m pytest dashboard/tests -q
range/.venv/bin/python -m pytest tests -q
node --check dashboard/bantis_dashboard/static/app.js
git diff --check
```

The optional browser reproduction requires Playwright and its Chromium build,
as documented in the dashboard guide. The browser run used a temporary Python
dependency directory and retained previews in `/tmp/bantis-m8-validation-preview`.
After the administrator correction, the complete browser check was repeated
with `--admin-setup`, covering the wizard, permissions, storage and sign-in as
well as the incident views. Its previews are in `/tmp/bantis-m8-admin-preview`.

## Evidence limits

Tests use SQLite and loopback services. Scenario external-tool results, model
providers and remote APIs are controlled stand-ins where specified by the
integration guide. No real Telegram message, production deployment, GitHub
write or live-provider analysis was performed for this validation. Local HTTP
notification retry fixtures do not establish the CI runner's TLS connectivity.
Upstream asyncio/websocket deprecation warnings remain visible.

Passing application checks does not establish NIST outcome achievement, ISO
conformity, operational detection latency or a completed Current/Target Profile.
The diploma documents are now supplied at handoff; actual operator acceptance,
submission and deployment validation remain separate follow-up.