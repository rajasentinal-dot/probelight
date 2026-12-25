# Architecture

Probelight is one Go binary. The UI is static files embedded with `go:embed`
and served from a loopback-only HTTP server; the browser talks to it over a
small JSON API plus a server-sent-events stream for live updates.

```
            browser (console)
                  │  JSON API + SSE   (loopback, token-gated)
            ┌─────▼─────┐
            │  api      │  internal/api
            └─────┬─────┘
   ┌──────────────┼───────────────┬───────────────┐
   │              │               │               │
┌──▼──┐       ┌───▼───┐       ┌────▼────┐     ┌────▼────┐
│proxy│       │ scan  │       │intruder │     │ tools   │
│     │       │engine │       │         │     │ decode/ │
└──┬──┘       └───┬───┘       └────┬────┘     │ diff/seq│
   │              │                │          └─────────┘
   └──────┬───────┴────────┬───────┘
      ┌───▼───┐        ┌────▼────┐
      │sender │        │ store   │  SQLite project file
      │(HTTP) │        └─────────┘
      └───────┘
          │
      ┌───▼───┐  ┌────────┐
      │ certs │  │  oast  │  out-of-band HTTP/DNS server
      └───────┘  └────────┘
```

## Packages

- **httpmsg** — byte-faithful HTTP/1.x parser and serialiser. Header order,
  case and duplicates are preserved; chunked bodies are de-chunked for editing;
  Content-Encoding (gzip/deflate/br/zstd) is decoded on demand. Hard limits
  guard against oversized heads and decompression bombs.
- **sender** — raw request delivery with connection pooling, optional upstream
  proxy (CONNECT), and TLS to the target. Sends bytes verbatim so hand-crafted
  requests keep their exact framing.
- **certs** — per-install ECDSA CA, cached short-lived leaf certificates per
  host for HTTPS interception.
- **proxy** — the intercepting proxy: CONNECT handling, TLS man-in-the-middle
  with the local CA, request/response interception and editing, match/replace
  rules, streaming passthrough, and WebSocket message capture (incl.
  permessage-deflate).
- **store** — the project file: flows, WebSocket messages, issues, key/value
  settings, and the scope. One SQLite database, WAL mode.
- **scan** — insertion-point discovery (query, body, JSON, cookie, header),
  passive checks, evidence-based active checks, the crawler, and the scan
  engine that ties them together under a request budget and scope.
- **session** — signs a scan in, applies cookies and tokens to each request,
  verifies the session against a check page, and renews it. Each sign-in starts
  a new generation; the scanner repeats work that spans two generations.
- **intruder** — payload-set expansion and the four attack modes, streamed.
- **tools** — Decoder transforms, the Myers diff behind Comparer, the entropy
  estimator behind Sequencer, and curl / CSRF-PoC generators.
- **oast** — out-of-band interaction server (HTTP + DNS) used to confirm blind
  command injection and SSRF.
- **report** — HTML / Markdown / CSV / JSON renderers.
- **api** — the local server, JSON endpoints, SSE, and Repeater. `ui/js` is the
  console, as plain ES modules without a build step: `core.js` (elements, API,
  dialogs, navigation), `grid.js` (virtual table), `message.js` (HTTP viewer and
  editor), `flows.js` (request lists and actions), and one file per tool.

The Windows icon and version details are in `cmd/probelight/rsrc_windows_*.syso`,
made with [go-winres](https://github.com/tc-hib/go-winres).

## Safety model

- The console binds to loopback only and requires a per-run token; cross-origin
  requests are refused (anti-DNS-rebinding / anti-CSRF).
- Active scanning and Intruder target checks require the target to be in the
  user-defined **Scope**. An empty scope means no active testing.
- Credentials go only to the login address the tester entered and to hosts in
  scope. They are held in memory, not in the project file. Recorded requests in
  the project file do contain session cookies, so treat it as confidential.
- Active checks are capped by a per-scan request budget and per-flow slices.
