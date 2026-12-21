# urlinspect

Formerly `url-inspect`; renamed to `urlinspect` in 0.2.0.

A standalone Rust CLI for inspecting HTTP response headers, Content Security Policies, certificates and negotiated TLS details. Works on private/VPN sites from a machine that can reach them. No Node.js, browser driver or external scanning service is required at runtime.

## Build and install

From this directory:

```sh
mise trust
mise install
mise run check
mise run build
mise run run -- https://example.com --csp --headers --cert --tls
```

`mise.toml` selects Rust 1.100.1 and provides build, formatting, lint, test, run and source-archive tasks. Run `mise tasks` to list them. `rust-toolchain.toml` selects the same toolchain for Cargo/rustup users without mise.

Or use Cargo directly:

```sh
cargo build --release --locked
cargo install --path . --locked
```

The executable is `target/release/urlinspect`; `cargo install` places it in your Cargo bin directory. See [RELEASING.md](RELEASING.md) for releases and Homebrew/mise distribution, and [CONTRIBUTING.md](CONTRIBUTING.md) for development.

## Usage

Running with no arguments, or a URL without an inspection switch, shows help without making a request. Use `--csp` for policies, `--headers` for all response headers, `--cert` for certificate information, and `--tls` for a direct TLS probe. These switches can be combined. `--cert-pem` implies `--cert`; `--require-csp` implies `--csp`.

Text output uses colour on terminals automatically, respecting `NO_COLOR`. Use `--color always` or `--color never` to override this. Redirected output is plain text by default, and JSON is always free of colour escapes.

```sh
# HTTPS is assumed when the scheme is omitted
urlinspect example.com --csp

# All response headers, including repeated Set-Cookie fields
urlinspect https://example.com --headers

# Negotiated TLS cipher/version, ALPN and key-exchange group
urlinspect https://example.com --tls

# Combined inspection
urlinspect https://example.com --csp --headers --cert --tls

# Certificate subject, issuer, SANs, validity dates and SHA-256 fingerprint
urlinspect https://example.com --cert

# Include the leaf certificate in PEM form
urlinspect https://example.com --cert-pem

# Machine-readable report, including raw policy strings and byte counts
urlinspect https://example.com --csp --cert --json

# Private CA bundle, added to the system trust store
urlinspect https://example.local --csp --cacert company-ca.pem

# Authenticated request; headers can be repeated
urlinspect https://example.local --csp -H 'Authorization: Bearer YOUR_TOKEN'

# Inspect the initial response only; skip HTML scanning
urlinspect http://example.local --csp --no-follow --headers-only

# Exit 2 if the final page has no enforced CSP (report-only is insufficient)
urlinspect https://example.local --require-csp

# Diagnose an invalid/untrusted certificate; output explicitly marks this
urlinspect https://example.local --cert --insecure

urlinspect --help
```

Prefer `--cacert` to `--insecure` for internal PKI. System CA roots and environment proxies (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`) are supported. `--no-proxy` bypasses proxy settings. With a TLS-inspecting corporate proxy, the displayed certificate is the certificate presented by that proxy.

Authentication headers are not logged, but command arguments may be visible in shell history and process listings. Custom headers are retained for same-origin redirects and permanently dropped after a cross-origin redirect, including if the chain later returns to the original origin. There is no browser login flow or cookie jar; inspect the status and final URL to confirm that the report describes the intended page rather than a login screen.

## What it reports

- Actual HTTP response version, remote socket address, and optional complete response headers. Repeated fields are preserved as separate JSON array entries. Header names are normalized to lowercase, and non-UTF-8 header bytes are replaced for display. Response headers can include cookies/session identifiers; handle saved reports accordingly. HTTP/2 negotiation is enabled; HTTP/3 is not tested.
- Each redirect hop, HTTP status and Location. Up to ten redirects are followed by default; use `--max-redirects N` or `--no-follow`.
- Every enforced and report-only CSP response header as a separate policy.
- CSP meta elements in the HTML head (case-insensitive `http-equiv` matching).
- Each policy's UTF-8 byte count. Meta attributes are entity-decoded before counting.
- Optional TLS **leaf** certificate information for each HTTPS response. Full certificate-chain inspection is not implemented. Expiry is displayed as a readable duration down to minutes, without a leading “in” (seconds are shown for durations below one minute), with expired certificates explicitly labelled. Months use 30 days and years use 365 days; the exact expiry date is also shown. JSON includes both `expiry` and `seconds_until_expiry`.

TLS hostname and chain validation is enabled by default. `valid_now` in certificate output refers only to the certificate's validity dates; it is not a separate chain-validation result. Request failures are errors, even when certificate display is requested. To inspect an expired/untrusted certificate, explicitly use `--insecure`.

HTML scanning reads up to 2 MiB of the decompressed body and reports truncation. HTML is interpreted as UTF-8 with replacement for invalid bytes. Redirect loops and HTTPS-to-HTTP downgrades are rejected. The timeout is per request, not for the entire chain.

This inspects policies actually returned by a server; it **does not generate a recommended CSP**, evaluate resistance to XSS, execute JavaScript, discover every application route, or prove that an SSO/chat flow works. Dynamically added meta tags are not discovered. Multiple enforced policies remain separate because browsers require every applicable policy to permit a resource. Report-only policies do not enforce restrictions. Responses such as 403/404 are still reported with a warning so their headers can be diagnosed.

Exit codes: `0` inspection completed; `1` request/parsing/output error; `2` command-line usage error or missing enforced policy with `--require-csp`.

## TLS probe and header inspection

`--tls` makes a **separate direct TLS handshake** to each HTTPS hop using its hostname/SNI and port. It reports the selected TLS version, cipher suite, ALPN, key-exchange group and leaf fingerprint. It offers TLS 1.2/1.3 and ALPN h2/http/1.1. This is the cipher selected for that probe, **not an enumeration of every cipher or protocol the server supports**. The actual HTTP version is reported independently from the HTTP response.

The direct TLS probe uses system trust roots, `--cacert` and `--insecure`, but does not use HTTP proxy settings or request authentication headers. It can fail on proxy-only networks while the HTTP inspection succeeds. A probe failure is reported as a warning. Load balancing or TLS interception can also produce a different certificate/protocol from the HTTP connection; differing leaf fingerprints are flagged. DNS resolution uses the OS resolver; the probe's connect/handshake timeout starts after DNS resolution.

`--headers` reports headers from a normal GET request, including on redirects and error pages. It requests `Accept-Encoding: identity` and disables automatic decompression so Content-Encoding/Content-Length are not silently removed. If a server still sends compressed HTML, headers remain visible but the HTML CSP meta scan is skipped with a warning. Other inspection modes retain normal decompression. HTTP trailers and headers for subresources loaded by a browser are not included.

## Homebrew and mise distribution

Prebuilt binaries for macOS (Apple Silicon and Intel) and Linux x86_64 are attached to each [GitHub release](https://github.com/cwoollard/urlinspect/releases).

### Homebrew

```sh
brew install cwoollard/tap/urlinspect
urlinspect --version
```

The formula lives in [cwoollard/homebrew-tap](https://github.com/cwoollard/homebrew-tap) and installs the release binary, so Rust is not needed. Linux ARM64 and Windows have no release binaries yet.

Upgrading from `url-inspect` (0.1.x): Homebrew trusts third-party formulas by name, so trust the renamed formula once and the upgrade migrates the old install:

```sh
brew update
brew trust --formula cwoollard/tap/urlinspect
brew upgrade urlinspect
```

### mise from prebuilt GitHub releases

```sh
mise use -g github:cwoollard/urlinspect@0.2.0
```

No custom mise plugin or registry entry is needed. See the [GitHub backend](https://mise.jdx.dev/dev-tools/backends/github.html) documentation.

Switching from `url-inspect` (0.1.x): the old `github:cwoollard/url-inspect` name still resolves through GitHub's redirect, but from 0.2.0 it installs a binary called `urlinspect`, so the `url-inspect` command disappears on upgrade. Switch to the new name and remove the old entry from your config:

```sh
mise use -g github:cwoollard/urlinspect
mise unuse -g github:cwoollard/url-inspect
```

mise's `minimum_release_age` setting hides newly published releases for a while, so a new version may not appear in `mise ls-remote` or `@latest` straight away.

### mise from Git source

On platforms without a release binary, build from the tag with mise's Cargo backend. This needs Rust and a linker:

```sh
mise use -g rust@stable
mise use -g 'cargo:https://github.com/cwoollard/urlinspect@tag:v0.2.0'
```

A tag selects a version; use a commit revision for an immutable pin. See the [Cargo backend](https://mise.jdx.dev/dev-tools/backends/cargo.html) documentation.

### Local installation

From a checkout:

```sh
mise exec -- cargo install --path . --locked
urlinspect --version
```

## Development

```sh
mise run check
mise run source-archive
```

The source-only archive task needs Python 3 for packaging. Direct Cargo equivalents for checks:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```
