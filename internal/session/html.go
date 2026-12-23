package session

import (
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/html"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
)

type field struct{ name, kind, value string }

type form struct {
	action string // absolute
	method string
	fields []field
}

// parseForms reads the forms of a page. Unlike the crawler, which only needs
// plausible requests, signing in needs exactly what a browser would submit.
func parseForms(base *url.URL, body []byte) []form {
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil {
		return nil
	}
	byID := map[string]*form{}
	var forms []*form
	attr := func(n *html.Node, k string) (string, bool) {
		for _, a := range n.Attr {
			if a.Key == k {
				return a.Val, true
			}
		}
		return "", false
	}
	resolve := func(raw string) string {
		if u, err := base.Parse(strings.TrimSpace(raw)); err == nil {
			u.Fragment = ""
			return u.String()
		}
		return base.String()
	}
	// First pass: the forms and <base>. Second pass: the fields, which may
	// point at a form elsewhere in the page through their form attribute.
	node := map[*html.Node]*form{}
	var walk func(*html.Node, func(*html.Node))
	walk = func(n *html.Node, f func(*html.Node)) {
		if n.Type == html.ElementNode {
			f(n)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, f)
		}
	}
	walk(doc, func(n *html.Node) {
		switch n.Data {
		case "base":
			if h, ok := attr(n, "href"); ok {
				if u, err := base.Parse(h); err == nil {
					base = u
				}
			}
		case "form":
			a, _ := attr(n, "action")
			m, _ := attr(n, "method")
			f := &form{action: resolve(a), method: strings.ToUpper(m)}
			if f.method != "POST" {
				f.method = "GET"
			}
			node[n] = f
			if id, ok := attr(n, "id"); ok && id != "" {
				byID[id] = f
			}
			forms = append(forms, f)
		}
	})
	walk(doc, func(n *html.Node) {
		if n.Data != "input" && n.Data != "textarea" && n.Data != "select" && n.Data != "button" {
			return
		}
		name, _ := attr(n, "name")
		if _, off := attr(n, "disabled"); off || name == "" {
			return
		}
		var f *form
		if id, ok := attr(n, "form"); ok {
			f = byID[id]
		} else {
			for p := n.Parent; p != nil && f == nil; p = p.Parent {
				f = node[p]
			}
		}
		if f == nil {
			return
		}
		v, _ := attr(n, "value")
		kind, _ := attr(n, "type")
		kind = strings.ToLower(kind)
		switch n.Data {
		case "input":
			if kind == "" {
				kind = "text"
			}
			if kind == "checkbox" || kind == "radio" {
				if _, on := attr(n, "checked"); !on {
					return
				}
				if v == "" {
					v = "on"
				}
			}
		case "button":
			if kind == "" {
				kind = "submit"
			}
		case "textarea":
			kind = "textarea"
			if n.FirstChild != nil {
				v = n.FirstChild.Data
			}
		case "select":
			kind, v = "select", ""
			first := true
			walk(n, func(o *html.Node) {
				if o.Data != "option" {
					return
				}
				_, sel := attr(o, "selected")
				if sel || first {
					if ov, ok := attr(o, "value"); ok {
						v = ov
					} else if o.FirstChild != nil {
						v = strings.TrimSpace(o.FirstChild.Data)
					}
				}
				first = false
			})
		}
		f.fields = append(f.fields, field{name, kind, v})
	})
	out := make([]form, len(forms))
	for i, f := range forms {
		out[i] = *f
	}
	return out
}

func (f form) passwords() (n int) {
	for _, x := range f.fields {
		if x.kind == "password" {
			n++
		}
	}
	return
}

// loginForm picks the form with exactly one password field: a registration or
// change-password form usually has two or more.
func loginForm(forms []form, passField string) *form {
	for i := range forms {
		if passField != "" {
			for _, x := range forms[i].fields {
				if x.name == passField {
					return &forms[i]
				}
			}
		} else if forms[i].passwords() == 1 {
			return &forms[i]
		}
	}
	return nil
}

var reUserField = regexp.MustCompile(`(?i)user|e-?mail|login|account|ident|^(id|uid|uname|name|log)$`)

// fill returns the submission a browser would make with these credentials, or
// ok=false when no username field is recognisable.
func (f *form) fill(cfg Config) (vals url.Values, ok bool) {
	pass, user := cfg.PassField, cfg.UserField
	before := ""
	for _, x := range f.fields {
		if x.kind == "password" && pass == "" {
			pass = x.name
			if user == "" {
				user = before
			}
		}
		if x.kind == "text" || x.kind == "email" || x.kind == "tel" {
			if cfg.UserField == "" && reUserField.MatchString(x.name) && (before == "" || !reUserField.MatchString(before)) {
				before = x.name
			} else if before == "" {
				before = x.name
			}
		}
	}
	if user == "" {
		user = before
	}
	if user == "" || pass == "" {
		return nil, false
	}
	vals = url.Values{}
	submitted := false
	for _, x := range f.fields {
		switch x.kind {
		case "reset", "button", "file", "image":
			continue
		case "submit": // a browser sends only the button that was pressed
			if submitted {
				continue
			}
			submitted = true
		}
		vals.Add(x.name, x.value)
	}
	vals.Set(user, cfg.Username)
	vals.Set(pass, cfg.Password)
	return vals, true
}

// ---- anti-CSRF tokens ----

var reToken = regexp.MustCompile(`(?i)csrf|xsrf|authenticity_?token|requestverificationtoken|^_?token$|nonce$`)

// IsTokenName reports whether a parameter looks like an anti-CSRF token.
func IsTokenName(n string) bool { return reToken.MatchString(n) }

type tokenKey struct{ action, name string }

type tokenVal struct {
	value     string
	source    page
	ambiguous bool // one page used several values for the same key
}

func isHTML(r *httpmsg.Response) bool {
	ct := r.ContentType()
	return ct == "text/html" || ct == "application/xhtml+xml"
}

func actionKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Scheme + "://" + u.Host + u.Path
}

// learnTokens records the newest anti-CSRF token for each form action.
func learnTokens(into map[tokenKey]tokenVal, src page, resp *httpmsg.Response) {
	if !isHTML(resp) {
		return
	}
	b := resp.Decoded()
	if !strings.Contains(strings.ToLower(string(b)), "<form") {
		return
	}
	here := map[tokenKey]tokenVal{}
	for _, f := range parseForms(src.url(), b) {
		for _, x := range f.fields {
			if x.value == "" || !IsTokenName(x.name) {
				continue
			}
			k := tokenKey{actionKey(f.action), x.name}
			v := tokenVal{value: x.value, source: src}
			if old, ok := here[k]; ok && old.value != x.value {
				v.ambiguous = true
			}
			here[k] = v
		}
	}
	for k, v := range here {
		if old, ok := into[k]; ok && old.ambiguous {
			continue
		}
		into[k] = v
	}
}

// replaceTokens rewrites token values in a URL-encoded string.
func replaceTokens(s string, get func(name string) (string, bool)) string {
	if s == "" {
		return s
	}
	parts := strings.Split(s, "&")
	for i, p := range parts {
		k, _, _ := strings.Cut(p, "=")
		n, err := url.QueryUnescape(k)
		if err != nil || !IsTokenName(n) {
			continue
		}
		if v, ok := get(n); ok {
			parts[i] = k + "=" + url.QueryEscape(v)
		}
	}
	return strings.Join(parts, "&")
}
