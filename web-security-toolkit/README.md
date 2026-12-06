# Web Security Toolkit

Small, defensive web application checks and authorized testing helpers.

## Published tools

| Tool | Purpose | Scope |
|---|---|---|
| [HTTP Security Header Audit](http-header-audit/) | Reviews common HTTP response security headers and cookie attributes | One explicitly supplied URL; a passive HEAD request; no crawling or redirect following |

## Assessment principles

- Prefer passive checks and safe HTTP methods.
- Make the target and request behavior explicit.
- Do not follow redirects or expand scope silently.
- Explain missing headers in context; a missing header is not automatically proof of an exploitable vulnerability.
- Keep output reproducible and document limitations.

## Safety

Use these tools only against applications you own or are explicitly authorized to assess. Read each tool's README before execution. This toolkit is intended for defensive review and does not replace application-specific threat modeling or a full security assessment.
