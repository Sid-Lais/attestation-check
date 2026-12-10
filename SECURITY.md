# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/Sid-Lais/attestation-check/security/advisories/new)
for this repository. Do not open a public issue for a suspected vulnerability.

Include the affected version or commit, a reproduction, and the impact.
Reports are acknowledged and coordinated privately before any publication.

## Supported versions

Only the latest release of `tee-verify` receives security fixes. Versions
before 1.0.1 can report `VERIFIED` for forged TDX, GPU, and model-output
evidence and must not be relied on.
