# Security Policy

websec-kit is a security library, so we take reports about it seriously.

## Supported versions

| Version        | Supported |
| -------------- | --------- |
| latest `0.x`   | Yes       |
| older releases | No        |

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
("Report a vulnerability" on the repository's **Security** tab).

Please include:

- the affected package and version (`websec-kit`, `@websec-kit/core`, `@websec-kit/frontend`, `@websec-kit/cli`),
- your configuration (redact secrets),
- steps to reproduce, or a minimal proof of concept,
- the impact you expect (what an attacker gains).

## What to expect

- Acknowledgement within **5 working days**.
- An initial assessment within **10 working days**.
- A fix or mitigation plan for confirmed issues, and credit in the release
  notes if you want it.

## Scope

In scope: bugs in websec-kit's own code, including unsafe defaults, middleware
ordering mistakes, and ways to bypass a protection the docs say is enabled.

Out of scope: vulnerabilities in the upstream packages we wrap (`helmet`,
`csrf-csrf`, `argon2`, ...): please report those to their maintainers. Also out
of scope: the `examples/vulnerable-app` demo, which is insecure on purpose.
