package scan

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

// Finding is a check result before it becomes a stored Issue.
type Finding struct {
	Type, Name, Severity, Confidence string
	Param, Detail, Evidence, Remedy  string
	CWE                              int
	Req, Resp                        []byte
}

// Passive inspects one captured exchange without sending anything.
func Passive(f *store.Flow, req *httpmsg.Request, resp *httpmsg.Response) []Finding {
	if resp == nil {
		return nil
	}
	var out []Finding
	add := func(fn Finding) { fn.Req, fn.Resp = f.Req, f.Resp; out = append(out, fn) }
	ct := resp.ContentType()
	htmlish := ct == "text/html" || ct == "application/xhtml+xml" || ct == ""
	secure := f.TLS

	if secure && !resp.Headers.Has("Strict-Transport-Security") {
		add(Finding{Type: "hsts", Name: "Strict-Transport-Security header missing", Severity: "low", Confidence: "certain", CWE: 319,
			Detail: "The response was served over HTTPS without an HSTS header, so a browser may be downgraded to HTTP by a network attacker.",
			Remedy: "Send Strict-Transport-Security with a max-age of at least 31536000, and includeSubDomains once every subdomain supports HTTPS."})
	}
	if htmlish {
		csp := resp.Headers.Get("Content-Security-Policy")
		switch {
		case csp == "":
			add(Finding{Type: "csp-missing", Name: "Content-Security-Policy header missing", Severity: "low", Confidence: "certain", CWE: 693,
				Detail: "No CSP was set, so the browser has no policy-level defence against injected scripts.",
				Remedy: "Add a Content-Security-Policy that names the sources the page needs and avoids 'unsafe-inline' for scripts."})
		case cspWeak(csp):
			add(Finding{Type: "csp-weak", Name: "Content-Security-Policy can be bypassed", Severity: "low", Confidence: "firm", Evidence: clip(csp, 300), CWE: 693,
				Detail: "The script-src policy allows 'unsafe-inline', a wildcard, or no script-src, which lets injected inline script run.",
				Remedy: "Remove 'unsafe-inline' and wildcards from script-src; use nonces or hashes."})
		}
		if !hasToken(resp.Headers.Get("X-Content-Type-Options"), "nosniff") {
			add(Finding{Type: "nosniff", Name: "X-Content-Type-Options header missing", Severity: "info", Confidence: "certain", CWE: 16,
				Detail: "Without nosniff some browsers may guess the content type and treat a response as script or HTML.",
				Remedy: "Send X-Content-Type-Options: nosniff on every response."})
		}
		if cf := resp.Headers.Get("X-Frame-Options"); cf == "" && !strings.Contains(strings.ToLower(resp.Headers.Get("Content-Security-Policy")), "frame-ancestors") {
			add(Finding{Type: "clickjacking", Name: "Clickjacking protection missing", Severity: "low", Confidence: "firm", CWE: 1021,
				Detail: "The HTML response sets neither X-Frame-Options nor a CSP frame-ancestors directive, so it can be framed by another site.",
				Remedy: "Set Content-Security-Policy: frame-ancestors 'none' (or 'self'), and X-Frame-Options: DENY for old browsers."})
		}
	}
	for _, sc := range resp.Headers.Values("Set-Cookie") {
		name, _, _ := strings.Cut(sc, "=")
		name = strings.TrimSpace(name)
		low := strings.ToLower(sc)
		session := reSession.MatchString(name)
		var miss []string
		if session && !strings.Contains(low, "httponly") {
			miss = append(miss, "HttpOnly")
		}
		if secure && !strings.Contains(low, "secure") {
			miss = append(miss, "Secure")
		}
		if !strings.Contains(low, "samesite") {
			miss = append(miss, "SameSite")
		}
		if len(miss) > 0 {
			sev := "info"
			if session {
				sev = "low"
			}
			add(Finding{Type: "cookie-flags", Name: "Cookie set without " + strings.Join(miss, ", "), Severity: sev, Confidence: "certain", Param: name, Evidence: clip(maskCookie(sc), 200), CWE: 614,
				Detail: fmt.Sprintf("The cookie %q is missing the %s attribute(s).", name, strings.Join(miss, ", ")),
				Remedy: "Set HttpOnly on session cookies, Secure on all cookies over HTTPS, and an explicit SameSite value."})
		}
	}
	if server := resp.Headers.Get("Server"); reVersion.MatchString(server) {
		add(Finding{Type: "version-disclosure", Name: "Server version disclosed", Severity: "info", Confidence: "firm", Evidence: "Server: " + server, CWE: 200,
			Detail: "The Server header reveals a product version, which helps an attacker match known vulnerabilities.",
			Remedy: "Remove or generalise the Server header."})
	}
	if x := resp.Headers.Get("X-Powered-By"); x != "" {
		add(Finding{Type: "tech-disclosure", Name: "Technology disclosed in X-Powered-By", Severity: "info", Confidence: "certain", Evidence: "X-Powered-By: " + x, CWE: 200,
			Detail: "The X-Powered-By header names the server technology.", Remedy: "Remove the X-Powered-By header."})
	}
	if ac := resp.Headers.Get("Access-Control-Allow-Origin"); ac == "*" && hasToken(resp.Headers.Get("Access-Control-Allow-Credentials"), "true") {
		add(Finding{Type: "cors", Name: "CORS allows any origin with credentials", Severity: "medium", Confidence: "certain", Evidence: "Access-Control-Allow-Origin: * / Allow-Credentials: true", CWE: 942,
			Detail: "The browser will not honour this exact pair, but it shows a permissive CORS policy that often reflects the Origin header unsafely. Confirm whether an arbitrary Origin is echoed back with credentials allowed.",
			Remedy: "Echo only an allowlisted Origin, and send Allow-Credentials only for trusted origins."})
	}

	if htmlish || ct == "text/plain" || strings.Contains(ct, "json") {
		body := resp.Decoded()
		if len(body) > 2<<20 {
			body = body[:2<<20]
		}
		for _, m := range scanSecrets(string(body)) {
			add(m)
		}
	}
	return out
}

var (
	reSession = regexp.MustCompile(`(?i)sess|sid|auth|token|jwt|csrf|xsrf|login|remember`)
	reVersion = regexp.MustCompile(`\d+\.\d+`)
	secretRes = []struct {
		name string
		re   *regexp.Regexp
		sev  string
	}{
		{"AWS access key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), "high"},
		{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`), "high"},
		{"Slack token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`), "high"},
		{"GitHub token", regexp.MustCompile(`\bgh[pousr]_[0-9A-Za-z]{36,}\b`), "high"},
		{"Private key block", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`), "high"},
		{"JSON Web Token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), "low"},
	}
)

func scanSecrets(body string) []Finding {
	var out []Finding
	for _, s := range secretRes {
		if m := s.re.FindString(body); m != "" {
			out = append(out, Finding{Type: "secret-" + strings.ReplaceAll(strings.ToLower(s.name), " ", "-"), Name: s.name + " disclosed in response", Severity: s.sev, Confidence: "firm", Evidence: mask(m), CWE: 200,
				Detail: "A string matching a " + s.name + " appeared in the response body. Confirm it is live before acting.",
				Remedy: "Remove the secret from client-reachable responses and rotate it."})
		}
	}
	return out
}

func cspWeak(csp string) bool {
	low := strings.ToLower(csp)
	dirs := map[string]string{}
	for _, d := range strings.Split(low, ";") {
		if d = strings.TrimSpace(d); d != "" {
			name, val, _ := strings.Cut(d, " ")
			dirs[name] = val
		}
	}
	s, ok := dirs["script-src"]
	if !ok {
		s, ok = dirs["default-src"]
	}
	if !ok {
		return true
	}
	return strings.Contains(s, "'unsafe-inline'") && !strings.Contains(s, "'nonce-") && !strings.Contains(s, "'strict-dynamic'") ||
		strings.Contains(s, "*") || strings.Contains(s, "http:") || strings.Contains(s, "data:")
}

func hasToken(h, tok string) bool {
	for _, p := range strings.FieldsFunc(strings.ToLower(h), func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if p == tok {
			return true
		}
	}
	return false
}

// maskCookie hides the value of a Set-Cookie header: evidence goes into
// reports, and the value may be a live session.
func maskCookie(sc string) string {
	pair, attrs, more := strings.Cut(sc, ";")
	name, val, ok := strings.Cut(pair, "=")
	if !ok || val == "" {
		return sc
	}
	out := name + "=" + mask(val)
	if more {
		out += ";" + attrs
	}
	return out
}

func mask(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + strings.Repeat("*", min(len(s)-8, 20)) + s[len(s)-4:]
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func itoa(n int) string { return strconv.Itoa(n) }
