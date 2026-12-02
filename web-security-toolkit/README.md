# Web Security Toolkit

A collection of small, defensive web application checks and authorized testing helpers.

## Published tools

- [HTTP Security Header Audit](http-header-audit/) — checks common HTTP response security headers and cookie attributes with one HEAD request to one URL. Uses only Python's standard library; includes offline unit tests.

Use tools only on applications you own or are explicitly authorized to assess. Read each tool's scope limitations and safety notes before running it. The HTTP header audit does not crawl, follow redirects, download response bodies, or scan multiple hosts.
