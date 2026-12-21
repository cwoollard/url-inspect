# Changelog

## 0.2.0

- Rename the tool from `url-inspect` to `urlinspect`: the command, package, release archives and GitHub repository. Homebrew users trust the renamed formula once (`brew trust --formula cwoollard/tap/urlinspect`), then `brew upgrade urlinspect` migrates the old install. mise users switch with `mise use -g github:cwoollard/urlinspect` and `mise unuse -g github:cwoollard/url-inspect`; the old name still resolves, but installs a `urlinspect` binary from 0.2.0. Scripts that call `url-inspect` need updating.

## 0.1.3

- Update the pinned Rust toolchain to 1.100.1.
- Document installing with Homebrew from cwoollard/homebrew-tap.

## 0.1.2

- Remove the AWS ALB limit warning from CSP reports, where it may not apply.

## 0.1.1

- Update the pinned Rust toolchain to 1.99.1.

## 0.1.0

- Inspect enforced/report-only CSP headers and HTML CSP meta tags.
- Show complete HTTP response headers, redirect hops, HTTP version and remote address.
- Inspect TLS leaf certificates, including SANs, validity dates, readable expiry, fingerprint and PEM.
- Probe negotiated TLS version, cipher suite, ALPN and key-exchange group on a separate direct connection.
- Support private CA bundles, custom request headers, proxy settings, JSON and terminal colours.
- Include mise tasks, CI checks, draft release packaging and a Homebrew formula template.
