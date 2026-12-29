# Findings and retests

A finding is an operator review of a retained exercise observation. Detector
incidents, controller approvals and catalog techniques remain separate. There
is no automatic classification of impact or control compliance.

## Enable review

Follow [administrator setup](engagements.md#enable-and-sign-in) and the
[exercise startup instructions](exercises.md#startup). Set the following in
the dashboard environment before starting it:

```bash
export DASHBOARD_FINDINGS_ENABLED=true
```

This host permission enables finding changes only. Exercise launch and scope
editing have independent switches. With the permission off, authenticated
operators can still read existing reviews and download their reports. The
dashboard needs private administrator storage. Token-only startup has no
engagement database.

## Review an observation

1. Select an engagement in **Exercises / Attack Path**. Choose a terminal run
   and a specific step, then choose **Review in Findings**. Alternatively,
   open `/findings`, choose **New candidate** and select a run and step.
   The picker lists the most recent 50 runs before filtering.
2. Describe the affected surface, measured behavior, severity rationale and
   remediation. Do not paste raw logs, credentials or private target addresses.
   The saved revision is a candidate.
3. Filter by severity or state and open the record. Check the observation,
   timestamp, target, attempt and terminal event ID. Event IDs alone do not
   establish receipt. Confirm the observation or dismiss it with a reason.
   Confirmation does not verify exploitability. An edit returns the finding
   to candidate review and preserves previous revisions.
4. Once remediation is recorded, explicitly start a fresh authorized exercise
   separately. Return to Findings, refresh context and select the review.
   Attach the new terminal run with a reason. Recording a retest never starts
   work. Reusing the original run or a run that predates the last decision is
   rejected. Target ID, URL, address pins, scenario and engagement must match.
5. Inspect the new disposition and follow **Inspect retest** back to Attack
   Path. A completed no-op always yields **inconclusive**. Another new run can
   follow an inconclusive result. Only a completed exercise with an original
   recorded attacker success and a matching subsequent defended or reproduced
   outcome supports those dispositions. These describe exercise observations,
   not proof that a vulnerability has been fixed. The current dispatcher
   supports only no-op execution.

## Storage and API

The private engagement database holds an append-only `finding_versions` table
created when editing is enabled. Keep the exercise and engagement databases
together for recovery. There are at most 100 versions per finding and 2,000
versions across the database. Records remain until operator-managed retention
of that private state. There is no attachment or filesystem upload endpoint.
Missing runs prevent new confirmation and retesting. Saved observation snapshots
remain readable if the source disappears while the engagement still exists.

Under `/api/engagements/{engagement_id}/findings`, GET lists findings and POST
creates a candidate using `run_id`, `step_id`, `title`, `surface`, `behavior`,
`severity`, `justification` and `remediation`. GET and PUT on `/{finding_id}`
read history and update the six descriptive fields. POST to `/{finding_id}/review`
with a decision and reason, or `/{finding_id}/retest` with a new run ID and
reason. Changes require an authenticated session and exact dashboard Origin.
All updates require the current integer revision. On HTTP 409, reload and review
the latest evidence instead of retrying blindly.

**Export redacted JSON** downloads `/{finding_id}/export` with stable key
ordering and no generated download timestamp. Recognized credential patterns
cause the entire affected text field to be replaced before persistence. This
heuristic can miss unusual secrets or mask legitimate descriptions. Inspect
every revision before sharing. Source payloads, target URLs, authorization
records and raw output are excluded from the evidence projection. Incident
techniques and control mappings remain available on the separate incident
walkthrough. They are never inferred from a run name.

## Disposable verification

Run the [exercise browser check](exercises.md#attack-path) with administrator
setup, exercises and a screenshots directory. It uses temporary databases, a
synthetic review and two completed local no-op runs. The directory receives
`synthetic-finding.json` and desktop and mobile captures. No real target effect
or Detection Engine receipt is required.