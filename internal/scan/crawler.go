package scan

import (
	"context"
	"html"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/session"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

var (
	reHref   = regexp.MustCompile(`(?i)(?:href|src|action)\s*=\s*["']?([^"'\s>]+)`)
	reForm   = regexp.MustCompile(`(?is)<form\b[^>]*>.*?</form>`)
	reAction = regexp.MustCompile(`(?i)action\s*=\s*["']?([^"'\s>]+)`)
	reMethod = regexp.MustCompile(`(?i)method\s*=\s*["']?(\w+)`)
	reInput  = regexp.MustCompile(`(?i)<(?:input|textarea|select)\b[^>]*\bname\s*=\s*["']?([^"'\s>]+)[^>]*>`)
	reType   = regexp.MustCompile(`(?i)\btype\s*=\s*["']?(\w+)`)
	reValue  = regexp.MustCompile(`(?i)\bvalue\s*=\s*["']?([^"'>]*)`)
)

const (
	crawlWave    = 24 // pages fetched before the session is verified
	crawlWorkers = 6
)

// Crawl visits in-scope pages starting from seed, follows links and redirects,
// submits discovered forms, and records each exchange. It stays within scope
// and stops at maxPages.
//
// With a session, pages are fetched in waves and a wave only counts when the
// session was live before and after it. A wave that lost the session is
// repeated one request at a time, which also reveals a request that ends the
// session by itself, such as a sign-out link with an unusual name.
func Crawl(ctx context.Context, c *sender.Client, sess *session.Session, st *store.Store, scope store.Scope, seed sender.Target, seedPath string, maxPages int, record func(*store.Flow, *httpmsg.Request, *httpmsg.Response)) (int, error) {
	type visit struct {
		target
		flow *store.Flow
		resp *httpmsg.Response
	}
	seen := map[string]bool{}
	var queue []target
	push := func(x target) {
		if !scope.Contains(x.t, x.r.Path()) {
			return
		}
		key := x.t.Origin() + " " + x.r.Method + " " + x.r.Target
		if seen[key] || len(seen) > maxPages*4 {
			return
		}
		seen[key] = true
		x.r.Headers.Set("Host", x.t.HostHeader())
		if sess != nil && sess.Avoid(x.t, x.r) != "" {
			return
		}
		queue = append(queue, x)
	}
	if seedPath == "" {
		seedPath = "/"
	}
	first := &httpmsg.Request{Method: "GET", Target: seedPath, Proto: "HTTP/1.1"}
	first.Headers.Set("Host", seed.HostHeader())
	first.Headers.Set("Accept", "text/html,*/*")
	push(target{seed, first})

	source := "crawler"
	if sess != nil {
		source = "signed-in"
	}
	fetch := func(x target) visit {
		v := visit{target: x}
		var res *sender.Result
		var err error
		if sess != nil {
			res, v.r, err = sess.Send(ctx, x.t, x.r, nil)
		} else {
			res, err = c.Send(ctx, x.t, x.r.Bytes(), false)
		}
		v.flow = store.NewFlow(source, x.t, v.r)
		if err != nil {
			v.flow.Error = err.Error()
			return v
		}
		v.resp = res.Resp
		v.flow.SetResponse(res.Resp, res.Duration)
		return v
	}

	count := 0
	for len(queue) > 0 && count < maxPages && ctx.Err() == nil {
		n := min(len(queue), crawlWave, maxPages-count)
		wave := queue[:n]
		queue = queue[n:]
		done := make([]visit, n)
		gen := 0
		if sess != nil {
			gen = sess.Gen()
		}
		var wg sync.WaitGroup
		slots := make(chan struct{}, crawlWorkers)
		for i, x := range wave {
			slots <- struct{}{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				done[i] = fetch(x)
				<-slots
			}()
		}
		wg.Wait()
		if sess != nil {
			if err := sess.Verify(ctx, gen); err != nil {
				return count, err
			}
			if sess.Gen() != gen {
				done = done[:0]
				for _, x := range wave {
					v, ended, err := alone(ctx, sess, func() visit { return fetch(x) })
					if err != nil {
						return count, err
					}
					if ended {
						sess.MarkEnder(x.t, x.r)
						continue
					}
					done = append(done, v)
				}
			}
		}
		if ctx.Err() != nil {
			break
		}
		for _, v := range done {
			count++
			_ = st.AddFlow(v.flow)
			if v.resp == nil {
				continue
			}
			record(v.flow, v.r, v.resp)
			if v.resp.Status >= 300 && v.resp.Status < 400 {
				if l, ok := resolveLink(baseURL(v.t, v.r.Target), v.resp.Headers.Get("Location")); ok {
					push(l)
				}
			}
			if v.resp.ContentType() == "text/html" {
				links, forms := extract(v.t, v.r.Target, string(v.resp.Decoded()))
				for _, l := range links {
					push(l)
				}
				for _, f := range forms {
					push(f)
				}
			}
		}
	}
	return count, nil
}

// alone runs f with nothing else using the session and verifies the session
// afterwards. When the session ends twice in a row, f is what ends it.
func alone[T any](ctx context.Context, sess *session.Session, f func() T) (out T, ended bool, err error) {
	for range 2 {
		gen := sess.Gen()
		out = f()
		if err = sess.Verify(ctx, gen); err != nil {
			return out, false, err
		}
		if sess.Gen() == gen {
			return out, false, nil
		}
	}
	return out, true, nil
}

type target struct {
	t sender.Target
	r *httpmsg.Request
}

func baseURL(t sender.Target, target string) *url.URL {
	if p, err := url.Parse(t.Origin() + target); err == nil {
		return p
	}
	return &url.URL{Scheme: t.Scheme(), Host: t.HostHeader(), Path: "/"}
}

func resolveLink(base *url.URL, raw string) (target, bool) {
	raw = strings.TrimSpace(html.UnescapeString(raw))
	if raw == "" || strings.HasPrefix(raw, "#") {
		return target{}, false
	}
	u, err := base.Parse(raw) // leaves javascript:, mailto: and the like with their own scheme
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return target{}, false
	}
	t, _, err := sender.TargetFromURL(u.String())
	if err != nil {
		return target{}, false
	}
	r := &httpmsg.Request{Method: "GET", Target: u.RequestURI(), Proto: "HTTP/1.1"}
	r.Headers.Set("Accept", "text/html,*/*")
	return target{t, r}, true
}

func extract(base sender.Target, basePath, body string) (links, forms []target) {
	bu := baseURL(base, basePath)
	add := func(raw string) {
		if l, ok := resolveLink(bu, raw); ok {
			links = append(links, l)
		}
	}
	// Forms first, so their inputs are not double-counted as plain links.
	formSpans := reForm.FindAllString(body, 200)
	for _, fhtml := range formSpans {
		action := bu.String()
		if m := reAction.FindStringSubmatch(fhtml); m != nil {
			if u, err := bu.Parse(html.UnescapeString(m[1])); err == nil {
				action = u.String()
			}
		}
		method := "GET"
		if m := reMethod.FindStringSubmatch(fhtml); m != nil {
			method = strings.ToUpper(m[1])
		}
		t, u, err := sender.TargetFromURL(action)
		if err != nil {
			continue
		}
		vals := url.Values{}
		for _, in := range reInput.FindAllStringSubmatch(fhtml, 100) {
			name := in[1]
			v := "test"
			if tm := reType.FindStringSubmatch(in[0]); tm != nil {
				switch strings.ToLower(tm[1]) {
				case "submit", "button", "image", "reset", "file":
					continue
				case "email":
					v = "test@example.com"
				case "number":
					v = "1"
				}
			}
			if vm := reValue.FindStringSubmatch(in[0]); vm != nil && vm[1] != "" {
				v = html.UnescapeString(vm[1])
			}
			vals.Set(name, v)
		}
		r := &httpmsg.Request{Method: method, Proto: "HTTP/1.1"}
		if method == "GET" {
			q := u.Query()
			for k, vs := range vals {
				q[k] = vs
			}
			u.RawQuery = q.Encode()
			r.Target = u.RequestURI()
		} else {
			r.Target = u.RequestURI()
			r.Body = []byte(vals.Encode())
			r.Headers.Set("Content-Type", "application/x-www-form-urlencoded")
			r.FixLength()
		}
		forms = append(forms, target{t, r})
	}
	for _, m := range reHref.FindAllStringSubmatch(body, 4000) {
		add(m[1])
	}
	return
}
