# Security Policy

## Scope

JICloud AI Antiva is a pre-release, non-executing model-artifact triage tool.
It computes integrity hashes, validates selected format headers, inspects ZIP
metadata, and emits machine-readable risk reports. A `clean` result only means
the implemented checks found no signal; it is **not** a malware certification
or a guarantee of safe model behavior.

## Reporting a vulnerability

Please report security issues privately instead of opening a public issue:

- Email: jicine1360-prog@users.noreply.github.com (GitHub contact for the
  repository owner) — or use GitHub's **Report a vulnerability** button under
  the repository's Security tab (private vulnerability reporting).
- Include: affected version/commit, reproduction steps, and impact.

We aim to acknowledge within 7 days and to publish a fix or mitigation plan
within 30 days for confirmed issues.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Notes for users

- Do not rely on a `clean` scan alone before loading a model. Prefer models
  from trusted sources and, where possible, load inside a sandbox.
- Threat feeds are local files loaded manually; there is no signed automatic
  feed update yet. Treat feed contents as untrusted input.
- The local audit log detects ordinary in-place edits and removed tail
  entries, but is not independent proof against a privileged attacker.
