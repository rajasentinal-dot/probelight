# Changelog

## 0.1.0 — first working version
- Intercepting proxy for HTTP, HTTPS and WebSockets, with a per-install local CA,
  match-and-replace rules, scope-limited interception, and streaming passthrough.
- Project file (SQLite): HTTP history with full-text search, site map, notes,
  WebSocket message log, issues and scope.
- Repeater, Intruder (sniper / battering-ram / pitchfork / cluster-bomb with
  list, number, brute-force and null payload sets, payload processing, grep and
  extract), Decoder (chained + smart decode + JWT), Comparer (word/line diff),
  Sequencer (token entropy).
- Passive checks (security headers, cookie flags, CORS, version/secret disclosure)
  and evidence-based active checks: reflected XSS, SQL injection
  (error/boolean/time), OS command injection, path traversal, open redirect,
  SSTI and SSRF.
- Built-in OAST server (HTTP + DNS) to confirm blind injection and SSRF.
- Browser console (embedded, loopback-only, token-gated) and reports in HTML,
  Markdown, CSV and JSON.
- Measured on the OWASP Benchmark: 0% false positives; XSS 75.6% true-positive
  rate. See docs/ACCURACY.md.
