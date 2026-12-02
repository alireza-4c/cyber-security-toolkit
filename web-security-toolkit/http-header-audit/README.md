# HTTP Security Header Audit

A small, passive checker for common HTTP response security headers. It uses only Python 3's standard library and makes **one `HEAD` request to one URL**. It does not download the response body, follow redirects, crawl links, or scan multiple hosts.

## Safety and authorization

Use this utility only against a website or application that you own or are explicitly authorized to assess. Even a `HEAD` request creates traffic and may be logged by the destination. Do not use it to probe third-party systems without permission. Start with a local test service or a staging environment.

The checker does not bypass TLS verification. HTTPS certificates are validated using Python's default trust store. Redirects are deliberately not followed: inspect the returned redirect destination separately only if it is within your authorized scope.

## Requirements

- Python 3.10 or newer
- No third-party packages

## Run

From this directory:

```bash
python3 http_header_audit.py https://your-authorized.example
python3 http_header_audit.py https://your-authorized.example/login --timeout 8
```

You can test against a local web application too:

```bash
python3 http_header_audit.py http://127.0.0.1:8000/
```

## Parameters

| Parameter | Description | Default / range |
|---|---|---|
| `url` | A single `http://` or `https://` URL. URLs containing embedded usernames/passwords are rejected. | Required |
| `-t`, `--timeout` | Maximum wait for the HTTP response, in seconds. | `5`; allowed `0.5`–`20` |

Only one request is sent. The method is `HEAD`; servers that do not implement `HEAD` may return `405 Method Not Allowed`. The tool reports that response and does not fall back to `GET`.

## What it checks

- `Strict-Transport-Security`: checked only for HTTPS; verifies that a positive `max-age` is present.
- `Content-Security-Policy`: reports whether a policy exists. Its directives still need application-specific review.
- `X-Content-Type-Options`: expects `nosniff`.
- Clickjacking protection: accepts CSP `frame-ancestors` or `X-Frame-Options: DENY` / `SAMEORIGIN`.
- `Referrer-Policy`: checks for a recognized policy value.
- `Permissions-Policy`: reports whether a policy exists; it does not judge whether each directive is appropriate.
- `Set-Cookie`: reports whether `Secure` (for HTTPS), `HttpOnly`, and `SameSite` attributes appear. Cookie values are never printed.

`PASS`, `WARN`, and `SKIP` are guidance, not a compliance verdict. A present header can still be weak or incorrect for a particular application.

## Example output

```text
URL: https://your-authorized.example
HTTP status: 200

Security headers:
  [PASS] Strict-Transport-Security: Present (max-age=31536000).
  [WARN] Content-Security-Policy: Missing. Define a policy appropriate for the application.
  [PASS] X-Content-Type-Options: Set to nosniff.
  [PASS] Clickjacking protection: X-Frame-Options is DENY.
  [PASS] Referrer-Policy: Present (strict-origin-when-cross-origin).
  [WARN] Permissions-Policy: Missing; consider explicitly restricting unused browser features.

Summary: 4 pass, 2 warning(s), 0 not applicable.
```

The example is illustrative; results depend on the target response.

## Tests

Run the offline unit tests (they start a temporary HTTP server on loopback):

```bash
python3 -m unittest -v
```

The tests cover header interpretation, cookie-attribute reporting, URL validation, timeout validation, and the no-redirect behavior. They do not contact an external host.

## Limitations

- Checks response headers only; it does not inspect HTML, JavaScript, TLS configuration, cookies set by client-side code, or application behavior.
- A `HEAD` response may differ from a `GET` response, and some servers reject `HEAD`.
- It does not follow redirects or check additional hosts.
- It cannot determine whether a CSP or Permissions-Policy is suitable for the application.
- It is not a vulnerability scanner or a substitute for a full security assessment.

## License

MIT; see the repository's root `LICENSE` file.
