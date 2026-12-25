# Changelog

## Unreleased
- New console. Site map, WebSocket messages, match-and-replace rules, notes and
  a log of all traffic have screens; before, they existed only in the API.
  Repeater has tabs and a history per tab, messages have syntax colours, search,
  hex and a safe rendering, and there are dark and light themes, a command
  palette and keyboard shortcuts.
- "Open browser" starts Chrome, Edge or Chromium with its own profile, already
  using the proxy and accepting its certificates.
- The console opens in its own window when one of those browsers is installed.
- Compressed responses are shown decoded, and search looks inside them.
- Intruder accepts one payload set per position, so pitchfork and cluster bomb
  work from the console, and each result keeps its request and response.
- Intruder now refuses targets outside the scope, as the documentation said.
- Rewrite rules, pass-through hosts and out-of-band settings survive a restart.
- Reports leave out findings marked as false positives or fixed.
- Repeater requests are saved to the project.
- A busy default port no longer stops the program from starting.
- LICENSE holds the full Apache-2.0 text.
- SQL injection is found in numeric values (`id = 1` without quotes), by true and
  false conditions and by delays, also when the page repeats the value or is
  long. A finding needs several pairs of conditions, made of the same
  characters, to agree. SQLite and SQL Server are covered better.
- What the browser sends to its maker (updates, models, suggestions) is passed on
  but no longer saved, held or reported, unless its host is in scope. A setting
  turns this off.
- Once a scope is set, passive findings are kept to the hosts in it.
- Signed-in scanning: login form, login API (cookie or bearer token), or a
  session supplied by the tester, with a "Save and test sign-in" button.
- A dropped session is noticed, renewed, and the interrupted checks are run
  again. Requests that would end the session are skipped and listed.
- The crawler follows redirects, decodes HTML entities in links and form
  values, and fetches pages in parallel.
- Cookie values are masked in passive findings and reports.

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
