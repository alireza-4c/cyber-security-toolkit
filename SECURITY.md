# Security Policy

## Supported scope

Security reports are welcome for code maintained in this repository. Please include the affected path, impact, prerequisites, and safe reproduction steps.

## Reporting a vulnerability

Please do not publish exploitable details in a public issue. Use GitHub's private vulnerability reporting feature for this repository, if enabled. If it is unavailable, contact the maintainer privately through the contact method listed on the maintainer's GitHub profile.

Allow reasonable time for investigation and remediation before public disclosure.

## Secret exposure

If a credential, token, private key, or other secret is found in the repository, treat it as compromised:
1. Revoke or rotate it immediately at the issuing service.
2. Identify affected systems and review access logs.
3. Remove the secret from current files and, where necessary, clean repository history.
4. Do not assume deleting a file in a later commit makes an exposed secret safe.

## Safe harbor

Only test systems you own or have explicit authorization to assess. Do not access, modify, disrupt, or retain other people's data.
