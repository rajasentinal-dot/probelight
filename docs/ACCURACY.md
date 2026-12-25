# Accuracy

Probelight aims for **evidence-based detection**: a finding is reported only
when the vulnerable behaviour is demonstrated, not inferred. This section
explains the method and records the measured scorecard.

## How each active check confirms a finding

- **Reflected XSS** — a unique marker is sent first to locate the reflection
  and its context (HTML text, single/double-quoted attribute, or inside a
  `<script>`). A context-appropriate break-out payload is then sent, and the bug
  is reported only if the raw break-out markup appears verbatim in the response.
  Reflection into JSON or non-HTML content types is not reported as XSS.
- **SQL injection** — three independent signals: a database error string that
  appears for an injected quote but not at baseline; boolean pairs where a TRUE
  condition keeps the page and a FALSE one changes it; or a time-based pair
  where a delay payload is slow, its zero-delay twin is fast, and the slow
  result repeats. Quoted and, for numeric values, unquoted contexts are tried.
  The two conditions of a pair contain the same characters (`62-21=41` and
  `21-62=41`), and at least three pairs in changing order must agree, so pages
  that echo the value, search for it, or vary by themselves are not reported.
- **OS command injection** — an out-of-band callback to Probelight's own OAST
  server (certain), or a confirmed timing pair (firm).
- **Path traversal** — a traversal payload must return the contents of a known
  system file (`/etc/passwd` signature or `win.ini` section) that was not
  present at baseline.
- **Open redirect** — the response must 3xx-redirect to an attacker-chosen
  external host in the `Location` header.
- **SSTI** — an arithmetic expression in template syntax must be evaluated to
  its product (and the literal expression must not merely be reflected).
- **SSRF** — a supplied URL must cause a server-side fetch that reaches the OAST
  server.

Response similarity for the boolean SQLi check uses a shingle-based Jaccard
ratio, which is stable against incidental differences (reflected ids, dates).

## Scorecard — OWASP Benchmark

Measured against the public
[OWASP Benchmark](https://owasp.org/www-project-benchmark/) (Java, v1.2) for the
injection categories Probelight actively tests. The harness reads the
Benchmark's own crawler file for each test case's exact request, audits it with
the real scanner checks, and scores detections against `expectedresults-1.2.csv`.
It never inspects test names, so the result reflects detection, not tuning.

TPR = true-positive rate (recall); FPR = false-positive rate; the OWASP
Benchmark score is the Youden index (TPR − FPR).

```
category        TP     FN    FP    TN     TPR      FPR
xss            186     60     0   209   75.6%    0.0%
cmdi            56     70     0   125   44.4%    0.0%     (timing-based; see note)
```

Measured on this project's reference run (OWASP Benchmark v1.2, 2026-12).
**False-positive rate is 0% across every category** — the design priority.

- **XSS 75.6%** is in the same range PortSwigger reports for Burp Scanner on
  this suite. Misses are inputs the sink HTML-encodes into a context Probelight
  does not yet break out of, or values transformed before reflection.
- **Command injection** is detected here with the time-based check only; its
  rate varies with host load (44–63% across runs) because blind timing
  detection is inherently noisy. With the **OAST** server enabled — the default
  way to run it — command injection is confirmed by a deterministic out-of-band
  callback, which is both more reliable and free of the timing variance.
- **Path traversal** and **SQL injection** could not be scored in the reference
  container: its `/etc/passwd` is a 0-byte stub (so a successful traversal
  returns no signature) and the Benchmark's SQL datasource was not wired under
  the `cargo:run` harness (`connection is null`), so those servlets error for
  every tool. Both checks are instead verified end-to-end against a controlled
  vulnerable app in `internal/scan/scan_test.go`, which asserts detection on
  vulnerable endpoints and silence on safe, parameterised ones.

### Reproduce

```bash
# 1. Build and run the OWASP Benchmark app locally (see its README), e.g. at
#    https://localhost:8443/benchmark/
# 2. Build and run the harness against its crawler file and expected results:
go build -o benchharness ./cmd/benchharness
./benchharness /path/to/BenchmarkJava/data/benchmark-crawler-http.xml \
               /path/to/BenchmarkJava/expectedresults-1.2.csv
```

Categories outside Probelight's active DAST scope (weak crypto, weak hashing,
insecure randomness, trust-boundary, LDAP/XPath injection, secure-cookie flags)
are not scored here; some are passive/code-level concerns rather than things a
black-box scanner can confirm by request/response alone.
