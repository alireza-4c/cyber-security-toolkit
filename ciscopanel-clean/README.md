# CiscoPanel — Sanitized Release (Not Yet Published)

This directory is reserved for a future clean release of CiscoPanel.

The existing private repository was found to contain database files and WireGuard configuration samples with key material, as well as application-level security concerns that require remediation. Its existing Git history must not be copied into this public repository.

No application source code is included here. A release will be considered only after:
- exposed keys and credentials are rotated;
- authentication, secret management, shell execution, debug mode, and privileged operations are reviewed and fixed;
- databases, runtime state, and operational configuration are excluded;
- dependencies and licensing are checked;
- tests and a fresh security review are completed.

Do not treat this placeholder as an installable or production-ready release.
