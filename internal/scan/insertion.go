// Package scan is the crawler and the passive and active vulnerability checks.
// Active checks aim for proof, not a guess: a reflected payload is only
// reported when it lands unencoded in an executable context, a SQL flaw only
// when the response changes consistently with a true/false pair or a timing
// pair, an injection only when it reaches Probelight's own out-of-band server.
package scan

import (
	"net/url"
	"sort"
	"strings"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
)

// Point is one place a payload can go.
type Point struct {
	Kind  string // query, body, cookie, param-json, header
	Name  string
	Value string
}

// base returns the request with the point set to v, framing fixed.
type setter func(v string) *httpmsg.Request

type insertion struct {
	Point
	set setter
}

func qEncode(vals []kv) string {
	var b strings.Builder
	for i, p := range vals {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		if p.hasEq {
			b.WriteByte('=')
			b.WriteString(p.v)
		}
	}
	return b.String()
}

type kv struct {
	k, v  string
	hasEq bool
	raw   bool // value kept verbatim (JSON), not url-encoded
}

func parseForm(s string) []kv {
	if s == "" {
		return nil
	}
	var out []kv
	for _, p := range strings.Split(s, "&") {
		k, v, eq := strings.Cut(p, "=")
		out = append(out, kv{k: k, v: v, hasEq: eq})
	}
	return out
}

// insertions lists every point and how to set it. encode controls whether the
// payload is url-encoded for that point.
func insertions(r *httpmsg.Request) []insertion {
	var out []insertion
	path, rawQ := r.Path(), r.Query()

	// Query parameters.
	for i, p := range parseForm(rawQ) {
		i, name := i, dec(p.k)
		out = append(out, insertion{Point{"query", name, dec(p.v)}, func(v string) *httpmsg.Request {
			q := parseForm(rawQ)
			q[i].v, q[i].hasEq = url.QueryEscape(v), true
			n := r.Clone()
			n.Target = path + "?" + qEncode(q)
			return n
		}})
	}

	ct, _, _ := strings.Cut(strings.ToLower(r.Headers.Get("Content-Type")), ";")
	ct = strings.TrimSpace(ct)
	body := string(r.Body)
	switch {
	case ct == "application/x-www-form-urlencoded":
		for i, p := range parseForm(body) {
			i, name := i, dec(p.k)
			out = append(out, insertion{Point{"body", name, dec(p.v)}, func(v string) *httpmsg.Request {
				f := parseForm(body)
				f[i].v, f[i].hasEq = url.QueryEscape(v), true
				n := r.Clone()
				n.Body = []byte(qEncode(f))
				n.FixLength()
				return n
			}})
		}
	case strings.HasPrefix(ct, "application/json") || strings.HasPrefix(ct, "text/json"):
		for _, jp := range jsonPoints(r.Body) {
			jp := jp
			out = append(out, insertion{Point{"param-json", jp.path, jp.value}, func(v string) *httpmsg.Request {
				n := r.Clone()
				n.Body = jp.set(v)
				n.FixLength()
				return n
			}})
		}
	}

	// Cookies.
	for _, c := range r.Headers.Values("Cookie") {
		for i, p := range strings.Split(c, ";") {
			i, cookie, name, val := i, c, "", ""
			name, val, _ = strings.Cut(strings.TrimSpace(p), "=")
			if name == "" {
				continue
			}
			out = append(out, insertion{Point{"cookie", name, val}, func(v string) *httpmsg.Request {
				parts := strings.Split(cookie, ";")
				n2, _, _ := strings.Cut(strings.TrimSpace(parts[i]), "=")
				parts[i] = " " + n2 + "=" + v
				n := r.Clone()
				n.Headers.Set("Cookie", strings.TrimPrefix(strings.Join(parts, ";"), " "))
				return n
			}})
		}
	}
	dedupe(&out)
	return out
}

func dec(s string) string {
	if u, err := url.QueryUnescape(s); err == nil {
		return u
	}
	return s
}

// dedupe keeps one insertion per kind+name so a repeated parameter is tested once.
func dedupe(out *[]insertion) {
	seen := map[string]bool{}
	k := (*out)[:0]
	for _, x := range *out {
		key := x.Kind + "\x00" + x.Name
		if !seen[key] {
			seen[key] = true
			k = append(k, x)
		}
	}
	*out = k
}

// SortPoints gives a stable order for reporting.
func SortPoints(p []Point) {
	sort.SliceStable(p, func(i, j int) bool {
		if p[i].Kind != p[j].Kind {
			return p[i].Kind < p[j].Kind
		}
		return p[i].Name < p[j].Name
	})
}

// interestingHeaders are request headers that servers commonly trust and
// reflect or act on, so Probelight tests them as insertion points even when the
// request did not carry them. These are classic reflected-XSS, SSRF and
// injection sinks.
var interestingHeaders = []string{"Referer", "User-Agent", "X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP"}

// headerInsertions returns a point for each interesting header, editing it in
// place when present or adding it when absent.
func headerInsertions(r *httpmsg.Request) []insertion {
	var out []insertion
	for _, name := range interestingHeaders {
		name := name
		idx := -1
		for i, h := range r.Headers {
			if strings.EqualFold(h.Name, name) {
				idx = i
				break
			}
		}
		cur := ""
		if idx >= 0 {
			cur = r.Headers[idx].Value
		}
		out = append(out, insertion{Point{"header", name, cur}, func(v string) *httpmsg.Request {
			n := r.Clone()
			if idx >= 0 {
				n.Headers[idx].Value = v
			} else {
				n.Headers.Set(name, v)
			}
			return n
		}})
	}
	return out
}

// insertionsWithHeaders is insertions plus the curated header points.
func insertionsWithHeaders(r *httpmsg.Request) []insertion {
	return append(insertions(r), headerInsertions(r)...)
}
