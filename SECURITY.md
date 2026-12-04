# Security policy

## Reporting a vulnerability

Report suspected security vulnerabilities privately through GitHub Security Advisories on this repository instead of opening a public issue.

Include the following details when available:

- The affected component, endpoint, or file path.
- Steps to reproduce the issue or a minimal proof of concept.
- The observed impact and any suggested mitigation.

## Scope and security model

Switch Lab is a local and lab-network switch management simulator. It is not designed for direct exposure to untrusted public networks.

By default, Switch Lab:

- Binds HTTP (`8000`), SNMP (`161/udp`), and CoA/Disconnect (`3799/udp`) on `127.0.0.1`.
- Encrypts stored credentials, shared secrets, and private keys at rest with a local Fernet key (`config.key`).
- Redacts stored secrets and private keys from API responses and UI state.
- Runs its container image as a non-root user.

Issues affecting authentication, session or CSRF enforcement, secret redaction or at-rest storage, file or path handling, and input validation are in scope for security reports.
