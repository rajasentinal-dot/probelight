# Probelight

**An open-source web security testing toolkit — an intercepting proxy, scanner
and manual-testing workbench in one binary.**

Probelight is a free alternative to the core of Burp Suite / OWASP ZAP for
authorized web application security testing. It is a single self-contained
program with a browser-based console: no runtime, no install step, no account.

![HTTP history with a request, its response and the inspector](docs/images/history.png)

> ⚠️ **Authorized testing only.** Probelight sends attack traffic. Only run
> active scans and the Intruder against systems you own or have explicit written
> permission to test. Active scanning is disabled until you add a target to the
> Scope.

## Features

| Area | What it does |
|---|---|
| **Proxy** | Intercept and edit HTTP, HTTPS and WebSocket traffic. Per-install local CA, match-and-replace rules, scope-limited interception. |
| **HTTP history** | Every request/response saved to a project file (SQLite) with full-text search, site map and notes. |
| **Repeater** | Re-send and hand-edit any request, in tabs that are saved with the project. Follow redirects, step back through earlier exchanges. |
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
Console  http://127.0.0.1:8777/?token=…
Proxy    127.0.0.1:8080
```

1. The console opens by itself. If it does not, open the Console address.
2. Press **Open browser**. It starts Chrome, Edge or Chromium with a separate
   profile that already uses the proxy and accepts its certificates.
3. Browse the site you are testing, add it under **Target > Scope**, and start a
   scan under **Scanner**.

![A finding with its evidence, request and response](docs/images/findings.png)

To use another browser, set its HTTP and HTTPS proxy to the Proxy address, then
visit `http://probelight.local/` through it to download the CA certificate and
trust it for websites. Remove the certificate when you finish.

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
