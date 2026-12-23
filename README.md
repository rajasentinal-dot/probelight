# Probelight

**An open-source web security testing toolkit — an intercepting proxy, scanner
and manual-testing workbench in one binary.**

Probelight is a free alternative to the core of Burp Suite / OWASP ZAP for
authorized web application security testing. It is a single self-contained
program with a browser-based console: no runtime, no install step, no account.

> ⚠️ **Authorized testing only.** Probelight sends attack traffic. Only run
> active scans and the Intruder against systems you own or have explicit written
> permission to test. Active scanning is disabled until you add a target to the
> Scope.

## Features

| Area | What it does |
|---|---|
| **Proxy** | Intercept and edit HTTP, HTTPS and WebSocket traffic. Per-install local CA, match-and-replace rules, scope-limited interception. |
| **HTTP history** | Every request/response saved to a project file (SQLite) with full-text search, site map and notes. |
| **Repeater** | Re-send and hand-edit any request; see timing and length. |
| **Intruder** | Automated payload attacks — sniper, battering-ram, pitchfork, cluster-bomb — with number/brute-force/list payloads, payload processing, grep-match and extract. |
| **Scanner** | Crawler + passive checks (headers, cookies, secrets, info disclosure) and active checks: reflected XSS, SQL injection (error/boolean/time), OS command injection, path traversal, open redirect, SSTI, SSRF. |
| **Signed-in scanning** | Scans pages behind a login with a login form, a login API or a session from your browser. Signs in again when the target drops the session, and repeats the checks that were interrupted. See [docs/SIGN-IN.md](docs/SIGN-IN.md). |
| **OAST** | Built-in out-of-band interaction server (HTTP + DNS) to confirm blind command injection and SSRF. |
| **Decoder** | Chained encode/decode/hash — URL, Base64, hex, HTML, Unicode, gzip, JWT — with smart auto-detect. |
| **Comparer** | Word- and line-level diff of two responses. |
| **Sequencer** | Token randomness analysis with an effective-entropy estimate. |
| **Reports** | HTML, Markdown, CSV and JSON. |

## Accuracy

Probelight's active checks are **evidence-based**: a finding is reported only
when the behaviour is demonstrated (an unencoded reflection in an executable
context, a consistent boolean/timing pair for SQLi, a verified out-of-band
callback for blind injection), which keeps false positives low. Detection is
measured against the public [OWASP Benchmark](https://owasp.org/www-project-benchmark/);
see [docs/ACCURACY.md](docs/ACCURACY.md) for the current scorecard and how to
reproduce it.

## Quick start

```bash
go build -o probelight ./cmd/probelight   # or download a release binary
./probelight
```

It prints a **Console URL** (loopback, token-protected) and a **Proxy address**:

```
Proxy   : http://127.0.0.1:8080  (CA at http://probelight.local/ca.crt)
Console : http://127.0.0.1:8777/?token=…
```

1. Open the Console URL in your browser.
2. Point your test browser's HTTP/HTTPS proxy at the Proxy address.
3. Visit `http://probelight.local/` through that proxy to download and trust the
   CA certificate (remove it when you finish).
4. Add your target to **Scope**, then browse and/or run a scan.

Run `./probelight -h` for flags (proxy/console addresses, project file,
upstream proxy, upstream-cert verification).

## Building

Requires Go 1.24+. Everything, including the UI, is embedded in the binary.

```bash
go test ./...
go build ./cmd/probelight
```

Cross-compile, e.g. for Windows:

```bash
GOOS=windows GOARCH=amd64 go build -o probelight.exe ./cmd/probelight
```

## Project layout

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
