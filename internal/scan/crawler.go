package scan

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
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

// Crawl visits in-scope pages starting from seed, follows links and submits
// discovered GET forms, and records each exchange. It stays within scope and
// stops at maxPages.
func Crawl(ctx context.Context, c *sender.Client, st *store.Store, scope store.Scope, seed sender.Target, seedPath string, maxPages int, record func(*store.Flow, *httpmsg.Request, *httpmsg.Response)) int {
	type job struct {
		t sender.Target
		r *httpmsg.Request
	}
	seen := map[string]bool{}
	var mu sync.Mutex
	queue := make(chan job, 4096)
	first := &httpmsg.Request{Method: "GET", Target: seedPath, Proto: "HTTP/1.1"}
	first.Headers.Set("Host", seed.HostHeader())
	first.Headers.Set("Accept", "text/html,*/*")
	seen[seed.Origin()+" GET "+seedPath] = true
	queue <- job{seed, first}

	var count int
	var wg sync.WaitGroup
	done := ctx.Done()
	push := func(t sender.Target, r *httpmsg.Request) {
		if !scope.Contains(t, r.Path()) {
			return
		}
		key := t.Origin() + " " + r.Method + " " + r.Target
		mu.Lock()
		dup := seen[key] || len(seen) > maxPages*4
		seen[key] = true
		mu.Unlock()
		if dup {
			return
		}
		select {
		case queue <- job{t, r}:
		default: // queue full: drop
		}
	}
	for w := 0; w < 6; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				case j := <-queue:
					mu.Lock()
					if count >= maxPages {
						mu.Unlock()
						return
					}
					count++
					mu.Unlock()
					r := j.r
					r.Headers.Set("Host", j.t.HostHeader())
					res, err := c.Send(ctx, j.t, r.Bytes(), false)
					f := store.NewFlow("crawler", j.t, r)
					if err != nil {
						f.Error = err.Error()
						_ = st.AddFlow(f)
						continue
					}
					f.SetResponse(res.Resp, res.Duration)
					_ = st.AddFlow(f)
					record(f, r, res.Resp)
					if res.Resp.ContentType() == "text/html" {
						links, forms := extract(j.t, r.Target, string(res.Resp.Decoded()))
						for _, l := range links {
							push(l.t, l.r)
						}
						for _, fr := range forms {
							push(fr.t, fr.r)
						}
					}
				default:
					return
				}
			}
		}()
	}
	wg.Wait()
	return count
}

type target struct {
	t sender.Target
	r *httpmsg.Request
}

func extract(base sender.Target, basePath, body string) (links, forms []target) {
	bu := &url.URL{Scheme: base.Scheme(), Host: base.HostHeader(), Path: "/"}
	if p, err := url.Parse(base.Origin() + basePath); err == nil {
		bu = p
	}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(strings.ToLower(raw), "javascript:") ||
			strings.HasPrefix(strings.ToLower(raw), "mailto:") || strings.HasPrefix(strings.ToLower(raw), "data:") || strings.HasPrefix(strings.ToLower(raw), "tel:") {
			return
		}
		u, err := bu.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		t, _, err := sender.TargetFromURL(u.String())
		if err != nil {
			return
		}
		r := &httpmsg.Request{Method: "GET", Target: u.RequestURI(), Proto: "HTTP/1.1"}
		r.Headers.Set("Accept", "text/html,*/*")
		links = append(links, target{t, r})
	}
	// Forms first, so their inputs are not double-counted as plain links.
	formSpans := reForm.FindAllString(body, 200)
	for _, fhtml := range formSpans {
		action := bu.String()
		if m := reAction.FindStringSubmatch(fhtml); m != nil {
			if u, err := bu.Parse(m[1]); err == nil {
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
				v = vm[1]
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
