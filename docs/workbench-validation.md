# Local workbench validation

This check covers the single-operator dashboard with the registered no-op
adapter. It uses disposable private state. Never substitute a retained operator
database for a test directory. Browser checks use fixture upstreams for the
walkthrough and response actions. A separate local engine verifies delivery
from the browser exercise worker. Docker validation is a distinct run.

## Reproduce

Use a Linux host with Python, Chromium system libraries and a functioning local
Docker Compose installation. From the checkout root, use an isolated environment:

```bash
cd "$(git rev-parse --show-toplevel)"
python3 -m venv .venv
P="$PWD/.venv/bin/python"
"$P" -m pip install -r dashboard/tests/requirements.txt -r .github/requirements-browser.txt -r detection-engine/requirements.txt -r tests/requirements.txt -r response-controller/requirements.txt
"$P" -m playwright install chromium
(cd dashboard && "$P" -m pytest -q)
(cd detection-engine && "$P" -m pytest -q tests)
(cd response-controller && "$P" -m pytest -q tests/test_recovery.py)
"$P" -m pytest -q tests/test_ci_contract.py tests/test_recovery_bundle.py tests/test_e2e_delivery_latency.py
"$P" detection-engine/tests/evaluate_correlation_rules.py
OUT="$HOME/.local/state/bantis-validation/$(date -u +%Y%m%dT%H%M%SZ)"
"$P" dashboard/scripts/browser_smoke.py --python "$P" --admin-setup --exercises --readiness --screenshots "$OUT"
"$P" dashboard/scripts/orchestration_smoke.py
```

The browser command requires a new directory and starts its own loopback
services. The Docker command builds a separate project with synthetic
configuration and removes its containers and volume on exit. Build cache and
local images can remain. An interrupted Docker run requires checking the
printed project identity before cleaning up any resources.

## Evidence

Preserve the private output directory. The manifest identifies the base revision,
hashes of measured sources, retained input and selected outputs, tool versions,
run and step IDs, original timestamps, outgoing event IDs and authenticated
receipts after restart. The base revision alone does not identify local edits.
The screenshots and synthetic export contain fixture data. Treat the export
as JSON and render its test markup as plain text. Avoid publishing the directory.

Verify recorded artifacts from the checkout root:

```bash
"$P" - "$OUT" <<'PY'
import hashlib, json, sys
from pathlib import Path
folder = Path(sys.argv[1])
manifest = json.loads((folder / "manifest.json").read_text())
for base, key in [(folder, "artifact_sha256"), (Path.cwd(), "source_sha256")]:
    for name, expected in manifest[key].items():
        assert hashlib.sha256((base / name).read_bytes()).hexdigest() == expected, name
print("Artifact and measured source hashes match")
PY
```

For manual inspection follow [administrator setup](engagements.md#enable-and-sign-in),
[worker and delivery configuration](exercises.md#startup) and
[review and retest](findings.md). The review host switch is independent of
scope editing and exercise launch. A dashboard alone cannot populate a fresh
installation. Operator-managed delivery also needs the trusted producer
registry and a separate running Detection Engine.

## Acceptance record

| Boundary | Local result | Evidence and limits |
|---|---|---|
| Required checks and runtime configuration | Passed | CI contract tests, disposable service startup, session checks. No hosted workflow or deployment ran. |
| Scope and explicit launch | Passed | Dashboard tests reject foreign targets, stale revisions, expired windows, redirect and address changes, and stopped execution. No-op never contacts a target. |
| Dispatch and interruption | Passed | Parallel admission, exclusive worker, cancellation and simulated crash after intent. A lost worker remains unknown without replay. |
| Capacity and recovery | Passed | One-slot outbox filled, capacity restored on restart, publication retried without executing again. Corrupt SQLite fixture refused. Controller recovery uses stand-in actions. |
| Cleanup | Initially failed, corrected | An injected cleanup exception racing cancellation was recorded as not required. The worker now retains failed cleanup and execution error after restart. No child-process cleanup was exercised. |
| Correlation | Initially failed, corrected | Two no-op observations produced a false burst. Lifecycle events now retain receipts without contributing to burst counts. Mixed and settled batches preserve actual scenario signals. |
| Containers | Passed | Disposable builds, dependency health, authenticated Range receipt, registry approval, synthetic event detection, restart persistence, dashboard incident read, provider disabled and project teardown. |
| Walkthrough and archive | Passed | Three retained incidents with five events, separate synthetic 601-event paging fixture, bounded current source excerpts, mapping scope, keyboard and reduced motion. |
| Live feed | Initially failed, corrected | The first receipt drill stopped with a missing step ID. The event feed dropped exercise references. Its scalar allowlist now retains run, attempt, scope, target, step and result fields while excluding raw output. |
| Review | Passed | Synthetic operator disposition, conflict and redaction checks. No-op retest remains inconclusive. No impact or compliance claim follows. |

The labelled correlation batch uses exact expected pattern lists. Timing covers
batch matching with constructed events, excluding scheduler waits and ingestion.
Delivery timing measures one sequential retry batch, excluding the injected
outage, backoff and process startup. Neither measurement is a service objective.

The dispatcher does not run the other catalog adapters. Git-mutating scenario
checks remain operator-only in an isolated disposable checkout with no remote
or operator state. The checkout-writing scenarios, package installation,
external integrations, production recovery and real vulnerability retests
were not validated. No live provider or messaging calls are required.

## Measured local run

On 2026-12-29, the local working tree based on `828ed4e` ran under Python
3.14.4, pytest 9.1.1, Playwright 1.61.0, Chromium 149.0.7827.55, Docker
29.1.3 and Compose 2.40.3. The final checks passed 414 dashboard tests,
156 detection tests, 89 CI contract, bundle and stalled-delivery checks,
10 controller recovery tests and 26 Range tests in the disposable stack.
Hosted CI and external integrations were outside this run.

The browser created one cancelled exercise and two completed no-ops. All three
terminal events remained pending during connection refusal. The successful
retry took 39.464 ms for the three requests together. Three authenticated
receipts remained identical after engine restart. The synthetic finding
matched the two completed events and its retest was inconclusive. Chromium
checked 1440, 768, 390 and 320 pixel widths. Ten selected artifact hashes,
nine source hashes and the unchanged archive input hash matched the manifest.

The separate synthetic batch exactly matched 5 of 5 positive cases and
generated incidents for 0 of 8 negative cases. Matching took 0.921 ms in
one process, or 456.713 ms including evaluator startup. These small,
hand-labelled regression cases do not estimate field detection rates.