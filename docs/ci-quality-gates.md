# CI quality and release gates

The workflow in `.github/workflows/ci.yml` runs for component, deployment, test
and `.github/` changes on `main` and pull requests targeting `main`. Pull
requests run checks without publication. Manual dispatch with an empty
`rollback_sha` is a no-op; a nonempty value follows the existing independent
rollback path.

## Required jobs

| Job | Scope |
| --- | --- |
| `build` | Range API image build and producer runtime import smoke check |
| `test` | Range Ruff, disposable Compose smoke and API tests on Python 3.11–3.14 |
| `component-test` | Separate Python 3.12 jobs for detection, gaps, recorded analysis and controller unit suites |
| `attack-sim-test` | Complete simulator suite, including fingerprint-marked tests |
| `dashboard-test` | Dashboard tests on Python 3.12/3.14; both JavaScript syntax checks |
| `security-e2e` | Root integration suite |
| `browser-test` | Token and administrator Chromium flows with disposable services and retained archive replay |
| `platform-build` | Detection and copilot Docker targets, without publication |
| `sast` | Semgrep across all runtime components and deployment files |
| `secrets-scan` | Gitleaks over Git history with secret values redacted |
| `dependency-scan` | Every runtime dependency manifest, plus Range and root test dependencies |
| `ci-contract` | Actionlint, release dependency regressions, durable delivery tests, artifact filtering and local notification transport |

`required-checks` runs even after an earlier failure. The actual gate rejects
missing, extra, failed, cancelled, skipped and unknown results. Every matrix
entry must succeed. Publication depends on this gate; staging depends on
publication; promotion requires both and an empty `BANTIS_PROMOTION_HOLD`.
Contract tests deliberately fail, cancel and skip each required job, execute
the real gate, and follow the workflow's publication/promotion dependency edges.
Notifications report incomplete and cancelled outcomes as unsuccessful.

Component suites use independent runner environments and working directories
to prevent import collisions. Root integration tests intentionally install
multiple components together and exercise their boundaries separately.

## Tools and output

Tool versions are pinned in `.github/requirements-*.txt`. Actionlint 1.7.12 and
Gitleaks 8.30.1 downloads are SHA-256 verified; Actions references use full
commit hashes. Semgrep retains the `p/default`, `p/python` and `p/dockerfile`
registry packs. Their rules and advisory data can change independently of
scanner versions; these checks are not an offline security database lock.
The Gap Detector runtime uses the standard library and has no runtime manifest.

Semgrep default file exclusions apply. Line-specific reviewed exceptions cover
parameter-bound SQLite statements with internal query fragments, numeric usage
counters, operator-selected interpreter arguments, fixed fixture origins and
configured HTTP(S) clients. Each has a source comment explaining its boundary;
no rule is disabled globally. Reassess exceptions when callers change.

Raw JUnit stays in runner temporary storage. `test_report.py` exports only
test/failure/error/skipped counts to seven-day artifacts. Test names, parameters,
messages and captured output are omitted. Missing XML emits a warning without a
fabricated result artifact; inspect the earlier prerequisite failure. Malformed
XML fails report generation. The release gate writes a job-result table to the
Actions summary.
Notifications use result enums, without scanner findings or test output.
SARIF goes to GitHub Security only for public repositories. Private queues,
secret stores, environment files and operator archives are not artifact inputs.

## Local checks

From the repository root, using Python 3.12 or newer:

```bash
python3 -m venv /tmp/bantis-contract
/tmp/bantis-contract/bin/python -m pip install -r .github/requirements-tests.txt
/tmp/bantis-contract/bin/python -m pytest tests/test_ci_contract.py tests/test_ci_notifications.py -q
node --check dashboard/bantis_dashboard/static/app.js
node --check dashboard/bantis_dashboard/static/walkthrough.js
```

Notification tests call loopback fixtures and send no external messages.
To reproduce a component matrix entry, use a fresh environment for each suite:

```bash
python3 -m venv /tmp/bantis-component
/tmp/bantis-component/bin/python -m pip install -r .github/requirements-tests.txt -r ai-copilot/requirements.txt -r ai-copilot/tests/requirements.txt
(cd ai-copilot && /tmp/bantis-component/bin/python -m pytest tests -q)
```

Replace `ai-copilot` with `detection-engine` or `response-controller` as needed.
For `gap-detector`, install `gap-detector/tests/requirements.txt`; its integration
test starts the Detection Engine and needs that runtime too. Dashboard tests
install `dashboard/tests/requirements.txt` and run `pytest dashboard/tests`
from the repository root. Full simulator/root suites may create scratch Git
commits; see [integration boundaries](../tests/README.md#running) before running
them. Do not describe a partial local run as a complete workflow run.

Browser checks use disposable services; external provider, Telegram and Compose
operations in administrator mode are fixtures:

```bash
python3 -m venv /tmp/bantis-browser
/tmp/bantis-browser/bin/python -m pip install -r dashboard/requirements.txt -r .github/requirements-browser.txt
/tmp/bantis-browser/bin/python -m playwright install --with-deps chromium
/tmp/bantis-browser/bin/python dashboard/scripts/browser_smoke.py --python /tmp/bantis-browser/bin/python --screenshots /tmp/bantis-browser-token
/tmp/bantis-browser/bin/python dashboard/scripts/browser_smoke.py --python /tmp/bantis-browser/bin/python --admin-setup --screenshots /tmp/bantis-browser-admin
```

These flows cover keyboard/mobile, Code, M8, stale states and historic archive
IDs, evidence and timestamps. Replay is not a newly executed attack. Optional
screenshots are local fixture output, not CI uploads. Browser installation may
need OS package privileges.

Security scans use separate tool environments and public package/advisory access:

```bash
python3 -m venv /tmp/bantis-sast
/tmp/bantis-sast/bin/python -m pip install -r .github/requirements-sast.txt
/tmp/bantis-sast/bin/semgrep scan --metrics off --disable-version-check --config p/default --config p/python --config p/dockerfile range attack-sim event_delivery detection-engine gap-detector ai-copilot response-controller dashboard deploy --sarif --output /tmp/bantis-semgrep.sarif --error --strict
python3 -m venv /tmp/bantis-audit
/tmp/bantis-audit/bin/python -m pip install -r .github/requirements-audit.txt
for manifest in range/api/requirements.txt range/tests/requirements.txt tests/requirements.txt attack-sim/requirements.txt detection-engine/requirements.txt ai-copilot/requirements.txt response-controller/requirements.txt dashboard/requirements.txt; do /tmp/bantis-audit/bin/pip-audit -r "$manifest" --strict || exit; done
```

## Images and deployment boundary

Local builds do not publish:

```bash
docker build -f range/api/Dockerfile -t bantis-range:ci-check .
docker build --target detection -f deploy/Dockerfile -t bantis-detection:ci-check .
docker build --target copilot -f deploy/Dockerfile -t bantis-copilot:ci-check .
```

Only the **Range API image** is published to GHCR, initially under its commit
SHA. Staging is a disposable runner-side Range simulation, not a full platform
deployment or remote rollout. Successful staging permits promotion to `latest`
unless held. Detection/copilot targets are validated without publication.
Registry permissions, remote artifacts and external notifications require an
authorized Actions run to verify.

For an operational application, follow the root [Quick start](../README.md#quick-start)
and [dashboard guide](../dashboard/README.md#run-locally). Starting only the
dashboard does not start upstream services or generate incidents.