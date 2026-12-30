# Security policy

Bantis is a local, single-operator security lab. The reference version is
`v1.3.0-workbench`. No version has a guaranteed security update schedule.

## Report a vulnerability

Use **Security → Report a vulnerability** on the
[repository security page](https://github.com/SYRRUS-Ali/Bantis/security)
when private reporting is available. If the button is missing, use a private
contact listed on the [maintainer profile](https://github.com/SYRRUS-Ali)
or request a private contact channel without posting technical details.

Include the affected tag or commit, component, expected behavior, observed
impact and a minimal example using disposable data. Remove credentials,
personal data, hostnames and private evidence. Keep sensitive details out
of public issues, pull requests, screenshots and logs.

## Operate the lab safely

- Keep services on loopback. Anyone who can reach the Detection Engine
  read endpoints can inspect their data.
- Use a separate private state directory. Protect the encryption key,
  producer credentials, session tokens, journals and backups.
- Use only authorized, disposable lab resources. The dashboard worker
  supports the no-op adapter. Standalone scenarios have separate boundaries.
- Leave external integrations disabled unless the operator has reviewed
  which evidence may leave the host.

See the [threat model](docs/threat-model.md), [controller security](docs/response-controller-security.md)
and [recovery runbook](docs/recovery-runbook.md).