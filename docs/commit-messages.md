# Commit message review

Use an English subject in the existing form:

```text
type: describe the change
```

Choose `feat` for new behavior or a new maintained lookup, `fix` for corrected
behavior, `docs` for documentation, and `chore` for maintenance across the
development workflow. Name the affected feature and its concrete result.
Use an imperative verb, avoid a trailing period, and keep the subject short
enough to scan in `git log --oneline`.

## Reviewing a change

Read the diff before judging the subject. Check that its type and wording
describe the final change, including its practical limits. Prefer a specific
subject such as `fix: show unclassified fallback for missing CSF mappings`
over `fix: handle errors`. Do not describe a manual lookup as automated
assessment or imply that a displayed CSF outcome proves compliance.

Add a body when the subject cannot explain the trigger, reason, or meaningful
tradeoff. Report validation actually performed and distinguish controlled
fixtures from operational evidence. Necessary implementation and regression
coverage belong in the same coherent change.

## Reviewing existing messages

Review the current week's subjects against their diffs. Preserve messages
that already communicate the result clearly; stylistic preference alone does
not require a rewrite. Record proposed wording separately from Git history.
Compare local commits with the cached upstream state and state when that
comparison has not been refreshed from the remote.

Changing a recorded message creates a different commit and can rewrite its
descendants. Rewording history is a separate, explicit operator action. A
maintenance review does not authorize amending, rebasing, or force-pushing
shared commits. Follow the session's Git restrictions.

Use Git's normal timestamps for new commits. A commit title does not need a
date or time. Do not set date overrides or claim that a review changed existing
messages when it only proposed improvements.

## Before handing off

Confirm that the subject matches the staged diff, relevant checks are recorded
accurately, and unrelated changes are excluded. Provide the suggested command
for the operator to run manually. No automatic history edits, commits, or
remote operations are part of this guide.