# Maintenance status

The workbench milestone is complete at `v1.3.0-workbench`. The project is
available as a reference for a single-operator lab. There is no scheduled
release cycle or guaranteed support period. The daily cadence used during
earlier milestones has ended.

## Reproduce the baseline

- Read the [operator guide](workbench-operations.md) before starting a fresh lab.
- Use [the validation procedure](workbench-validation.md) with disposable state.
  Keep screenshots and exports private until reviewed for disclosure.
- Consult the [security policy](../SECURITY.md) for reporting and the
  [recovery runbook](recovery-runbook.md) before working with retained data.

## If maintenance resumes

Reproduce a regression against the affected tag, document its impact and
run the relevant component tests. Repeat browser and recovery checks when
a change affects evidence, storage or service boundaries. Record the exact
revision and distinguish fixture results from deployment evidence.

Keep published tags intact. Changes to application behavior belong in a new
revision with its own [release checks](ci-quality-gates.md).