package api

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/intruder"
	"github.com/rajasentinal-dot/probelight/internal/oast"
	"github.com/rajasentinal-dot/probelight/internal/proxy"
	"github.com/rajasentinal-dot/probelight/internal/report"
	"github.com/rajasentinal-dot/probelight/internal/scan"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/session"
	"github.com/rajasentinal-dot/probelight/internal/store"
	"github.com/rajasentinal-dot/probelight/internal/tools"
)

//go:embed ui
var uiFS embed.FS

type Server struct {
	Store     *store.Store
	Proxy     *proxy.Proxy
	Client    *sender.Client
	Engine    *scan.Engine
	OAST      *oast.Server
	Scope     func() store.Scope
	SetScope  func(store.Scope) error
	SignIn    func() session.Config // with secrets
	SetSignIn func(session.Config) error
	Token     string // required in the X-Probelight-Token header or ?token=
	Info      Info

	// OpenBrowser starts a browser that already uses the proxy and trusts its
	// certificates. It is nil when no suitable browser is installed.
	OpenBrowser func(url string) error

	attacks  attacks
	repeater *Repeater
	events   *events
	mux      *http.ServeMux
}

func New(s *Server) *Server {
	s.events = newEvents()
	s.repeater = &Repeater{client: s.Client, store: s.Store, onFlow: func(f *store.Flow) { s.events.emit(ev("flow", f)) }}
	s.Proxy.OnEvent = func(kind string, v any) { s.events.emit(ev(kind, v)) }
	// Keep any flow handler the caller set (passive scanning) and add the UI
	// event on top, rather than replacing it.
	prevOnFlow := s.Proxy.OnFlow
	s.Proxy.OnFlow = func(f *store.Flow, rq *httpmsg.Request, rs *httpmsg.Response) {
		if prevOnFlow != nil {
			prevOnFlow(f, rq, rs)
		}
		s.events.emit(ev("flow", f))
	}
	s.Engine.OnIssue = func(i *store.Issue) { s.events.emit(ev("issue", i.ID)) }
	s.Engine.OnProgress = func(p scan.Progress) { s.events.emit(ev("scan", p)) }
	s.OAST.OnHit = func(h oast.Hit) { s.events.emit(ev("oast", h)) }
	s.routes()
	return s
}

func ev(kind string, v any) string {
	b, _ := json.Marshal(map[string]any{"kind": kind, "v": v})
	return string(b)
}

func (s *Server) routes() {
	m := http.NewServeMux()
	h := func(f func(http.ResponseWriter, *http.Request) (any, error)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			v, err := f(w, r)
			if err != nil {
				code := http.StatusBadRequest
				var he httpError
				if errors.As(err, &he) {
					code = he.code
				}
				writeJSON(w, code, map[string]string{"error": err.Error()})
				return
			}
			if v != nil {
				writeJSON(w, 200, v)
			}
		}
	}
	m.HandleFunc("/api/events", s.handleEvents)
	m.HandleFunc("/api/status", h(s.status))
	m.HandleFunc("/api/ui", h(s.uiState))
	m.HandleFunc("/api/browser", h(s.browser))
	m.HandleFunc("/api/ca", s.ca)
	m.HandleFunc("/api/intruder/result", h(s.intruderResult))
	m.HandleFunc("/api/history", h(s.history))
	m.HandleFunc("/api/flow/", h(s.flow))
	m.HandleFunc("/api/note", h(s.note))
	m.HandleFunc("/api/sitemap", h(s.sitemap))
	m.HandleFunc("/api/ws", h(s.wsList))
	m.HandleFunc("/api/scope", h(s.scope))
	m.HandleFunc("/api/proxy/config", h(s.proxyConfig))
	m.HandleFunc("/api/proxy/held", h(s.held))
	m.HandleFunc("/api/proxy/resolve", h(s.resolve))
	m.HandleFunc("/api/repeater", h(s.repeat))
	m.HandleFunc("/api/intruder", s.handleIntruder)
	m.HandleFunc("/api/decoder", h(s.decode))
	m.HandleFunc("/api/compare", h(s.compare))
	m.HandleFunc("/api/sequencer", h(s.sequence))
	m.HandleFunc("/api/scan/start", h(s.scanStart))
	m.HandleFunc("/api/scan/stop", h(s.scanStop))
	m.HandleFunc("/api/scan/progress", h(s.scanProgress))
	m.HandleFunc("/api/signin", h(s.signIn))
	m.HandleFunc("/api/signin/test", h(s.signInTest))
	m.HandleFunc("/api/issues", h(s.issues))
	m.HandleFunc("/api/issue/", h(s.issue))
	m.HandleFunc("/api/oast", h(s.oastHandler))
	m.HandleFunc("/api/oast/payload", h(s.oastPayload))
	m.HandleFunc("/api/report", s.handleReport)
	m.HandleFunc("/api/tools/curl", h(s.curl))
	m.HandleFunc("/api/tools/csrf", h(s.csrf))

	sub, _ := fs.Sub(uiFS, "ui")
	// Types are fixed here because Go asks the registry on Windows, where .js is
	// sometimes text/plain and browsers then refuse to run it as a module.
	types := map[string]string{".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml"}
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if name == "" {
			name = "index.html"
		}
		b, err := fs.ReadFile(sub, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", types[path.Ext(name)]+"; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-src 'self' about:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		_, _ = w.Write(b)
	})
	s.mux = m
}

type httpError struct {
	code int
	msg  string
}

func (e httpError) Error() string { return e.msg }
func errCode(code int, format string, a ...any) error {
	return httpError{code, fmt.Sprintf(format, a...)}
}

// ServeHTTP checks the token, pins to loopback, and forbids cross-site use.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Only same-origin and simple navigations: block DNS-rebinding and CSRF
	// from a page the tester happens to visit.
	if o := r.Header.Get("Origin"); o != "" && !isLocalOrigin(o) {
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		tok := r.Header.Get("X-Probelight-Token")
		if tok == "" {
			tok = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.Token)) != 1 {
			http.Error(w, "missing or wrong token", http.StatusUnauthorized)
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func isLocalOrigin(o string) bool {
	u := strings.TrimPrefix(strings.TrimPrefix(o, "http://"), "https://")
	host, _, err := net.SplitHostPort(u)
	if err != nil {
		host = u
	}
	return host == "localhost" || host == "127.0.0.1" || host == "[::1]" || host == "::1"
}

// Serve listens on addr and blocks. addr should be a loopback address.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 15 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	ch := s.events.sub()
	defer s.events.unsub(ch)
	fmt.Fprint(w, "retry: 2000\n\n")
	fl.Flush()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case msg := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", msg)
			fl.Flush()
		}
	}
}

func body[T any](r *http.Request) (T, error) {
	var v T
	err := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<20)).Decode(&v)
	return v, err
}

// ---- history and flows ----

func (s *Server) history(_ http.ResponseWriter, r *http.Request) (any, error) {
	v := r.URL.Query()
	list := func(k string) []string {
		return strings.FieldsFunc(v.Get(k), func(r rune) bool { return r == ',' })
	}
	q := store.Query{Search: v.Get("q"), Sources: list("source"), Host: v.Get("host"), Method: v.Get("method"),
		Types: list("type"), Noted: v.Get("noted") != "", Prefix: v.Get("prefix")}
	for _, c := range list("status") {
		n, err := strconv.Atoi(c)
		if err != nil {
			return nil, fmt.Errorf("bad status class %q", c)
		}
		q.Statuses = append(q.Statuses, n)
	}
	q.Before, _ = strconv.ParseInt(v.Get("before"), 10, 64)
	q.Limit, _ = strconv.Atoi(v.Get("limit"))
	if o := v.Get("origin"); o != "" {
		t, _, err := sender.TargetFromURL(o)
		if err != nil {
			return nil, err
		}
		q.Target = &t
	}
	if v.Get("scope") != "" {
		q.Keep = s.Scope().Contains
	}
	flows, err := s.Store.Flows(q)
	if err != nil {
		return nil, err
	}
	return map[string]any{"flows": flows}, nil
}

func (s *Server) flow(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/api/flow/"), 10, 64)
	if err != nil {
		return nil, err
	}
	f, err := s.Store.Flow(id)
	if err != nil {
		return nil, errCode(404, "no such request")
	}
	resp, dec := viewResponse(f.Resp)
	return map[string]any{"flow": f, "req": proxy.Latin1(f.Req), "resp": resp, "decoded": dec, "url": f.URL(), "target": f.Target,
		"inScope": s.Scope().Contains(f.Target, f.Path)}, nil
}

func (s *Server) note(_ http.ResponseWriter, r *http.Request) (any, error) {
	in, err := body[struct {
		ID   int64  `json:"id"`
		Note string `json:"note"`
	}](r)
	if err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, s.Store.SetNote(in.ID, in.Note)
}

func (s *Server) sitemap(_ http.ResponseWriter, r *http.Request) (any, error) {
	m, err := s.Store.SiteMap()
	return map[string]any{"entries": m}, err
}

func (s *Server) wsList(_ http.ResponseWriter, r *http.Request) (any, error) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 500
	}
	msgs, err := s.Store.WS(limit)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, len(msgs))
	for i, m := range msgs {
		out[i] = map[string]any{"id": m.ID, "flow": m.Flow, "ts": m.TS, "dir": m.Dir, "op": m.Op, "url": m.URL, "data": proxy.Latin1(m.Data)}
	}
	return map[string]any{"messages": out}, nil
}

// ---- scope ----

func (s *Server) scope(_ http.ResponseWriter, r *http.Request) (any, error) {
	if r.Method == "POST" {
		in, err := body[struct {
			Scope store.Scope `json:"scope"`
		}](r)
		if err != nil {
			return nil, err
		}
		if err := in.Scope.Validate(); err != nil {
			return nil, err
		}
		if err := s.SetScope(in.Scope); err != nil {
			return nil, err
		}
	}
	return map[string]any{"scope": s.Scope()}, nil
}

// ---- proxy ----

func (s *Server) proxyConfig(_ http.ResponseWriter, r *http.Request) (any, error) {
	if r.Method == "POST" {
		in, err := body[proxy.Config](r)
		if err != nil {
			return nil, err
		}
		if err := s.Proxy.SetConfig(in); err != nil {
			return nil, err
		}
		// Interception is not restored at the next start: a browser that hangs
		// because of a forgotten switch is a poor welcome.
		saved := in
		saved.Intercept, saved.InterceptResponse = false, false
		if err := s.Store.Put("proxyConfig", saved); err != nil {
			return nil, err
		}
	}
	c := s.Proxy.Config()
	if c.Rules == nil {
		c.Rules = []proxy.Rule{}
	}
	if c.Passthrough == nil {
		c.Passthrough = []string{}
	}
	return map[string]any{"config": c}, nil
}

func (s *Server) held(_ http.ResponseWriter, r *http.Request) (any, error) {
	return map[string]any{"held": s.Proxy.Held()}, nil
}

func (s *Server) resolve(_ http.ResponseWriter, r *http.Request) (any, error) {
	in, err := body[struct {
		ID   int64  `json:"id"`
		Drop bool   `json:"drop"`
		Raw  string `json:"raw"`
	}](r)
	if err != nil {
		return nil, err
	}
	var raw []byte
	if in.Raw != "" {
		raw = proxy.FromLatin1(in.Raw)
	}
	return map[string]bool{"ok": true}, s.Proxy.Resolve(in.ID, in.Drop, raw)
}

// ---- repeater ----

func (s *Server) repeat(_ http.ResponseWriter, r *http.Request) (any, error) {
	in, err := body[struct {
		Target    sender.Target `json:"target"`
		Raw       string        `json:"raw"`
		FixLength bool          `json:"fixLength"`
	}](r)
	if err != nil {
		return nil, err
	}
	if in.Target.Host == "" {
		return nil, errors.New("set a target host")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, resp := s.repeater.Send(ctx, in.Target, proxy.FromLatin1(in.Raw), in.FixLength)
	if resp != nil {
		res.Resp, res.Decoded = viewResponse(resp.Bytes())
	}
	return res, nil
}

// ---- decoder, comparer, sequencer ----

func (s *Server) decode(_ http.ResponseWriter, r *http.Request) (any, error) {
	in, err := body[struct {
		Input string   `json:"input"`
		Ops   []string `json:"ops"`
		Smart bool     `json:"smart"`
	}](r)
	if err != nil {
		return nil, err
	}
	raw := proxy.FromLatin1(in.Input)
	ops := in.Ops
	if in.Smart {
		ops = tools.Smart(raw)
	}
	outs, err := tools.Chain(raw, ops)
	steps := make([]tools.Step, 0, len(outs))
	for i, o := range outs {
		steps = append(steps, tools.Step{Op: ops[i], Out: proxy.Latin1(o)})
	}
	res := map[string]any{"ops": ops, "steps": steps}
	if err != nil {
		res["error"] = err.Error()
	}
	return res, nil
}

func (s *Server) compare(_ http.ResponseWriter, r *http.Request) (any, error) {
	in, err := body[struct {
		A     string `json:"a"`
		B     string `json:"b"`
		Words bool   `json:"words"`
	}](r)
	if err != nil {
		return nil, err
	}
	return map[string]any{"parts": tools.Diff(in.A, in.B, in.Words)}, nil
}

func (s *Server) sequence(_ http.ResponseWriter, r *http.Request) (any, error) {
	in, err := body[struct {
		Tokens []string `json:"tokens"`
	}](r)
	if err != nil {
		return nil, err
	}
	return tools.Sequence(in.Tokens)
}

// ---- scanner ----

func (s *Server) scanStart(_ http.ResponseWriter, r *http.Request) (any, error) {
	in, err := body[struct {
		URL     string       `json:"url"`
		Options scan.Options `json:"options"`
	}](r)
	if err != nil {
		return nil, err
	}
	t, u, err := sender.TargetFromURL(in.URL)
	if err != nil {
		return nil, err
	}
	if err := s.Engine.Start(t, u.Path, in.Options); err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}

// signIn reads or saves the sign-in settings. Secrets go in and never come
// back out: the reply only says whether one is held.
func (s *Server) signIn(_ http.ResponseWriter, r *http.Request) (any, error) {
	if r.Method == "POST" {
		in, err := body[session.Config](r)
		if err != nil {
			return nil, err
		}
		in = in.WithSecretsFrom(s.SignIn())
		if err := in.Validate(); err != nil {
			return nil, err
		}
		if err := s.SetSignIn(in); err != nil {
			return nil, err
		}
	}
	c := s.SignIn()
	return map[string]any{"config": c.Redacted(), "hasPassword": c.Password != "", "hasSession": c.Cookie != "" || c.Headers != ""}, nil
}

// signInTest signs in once with the saved settings and reports how the
// session was recognised.
func (s *Server) signInTest(_ http.ResponseWriter, r *http.Request) (any, error) {
	in, err := body[struct {
		URL string `json:"url"`
	}](r)
	if err != nil {
		return nil, err
	}
	t, u, err := sender.TargetFromURL(in.URL)
	if err != nil {
		return nil, fmt.Errorf("target URL: %w", err)
	}
	c := s.SignIn()
	if !c.Enabled {
		return nil, errors.New("turn the sign-in on first")
	}
	if !s.Scope().Contains(t, u.Path) {
		return nil, fmt.Errorf("%s%s is not in scope: add it first", t.Origin(), u.Path)
	}
	ses, err := session.New(s.Client, c, s.Scope(), t, u.Path)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	return ses.Start(ctx)
}

func (s *Server) scanStop(_ http.ResponseWriter, r *http.Request) (any, error) {
	s.Engine.Stop()
	return map[string]bool{"ok": true}, nil
}

func (s *Server) scanProgress(_ http.ResponseWriter, r *http.Request) (any, error) {
	return s.Engine.Progress(), nil
}

func (s *Server) issues(_ http.ResponseWriter, r *http.Request) (any, error) {
	is, err := s.Store.Issues(false)
	if err != nil {
		return nil, err
	}
	scan.SortIssues(is)
	return map[string]any{"issues": is, "summary": scan.Summary(is)}, nil
}

func (s *Server) issue(_ http.ResponseWriter, r *http.Request) (any, error) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/issue/")
	if id, ok := strings.CutSuffix(rest, "/status"); ok && r.Method == "POST" {
		n, _ := strconv.ParseInt(id, 10, 64)
		in, err := body[struct {
			Status string `json:"status"`
		}](r)
		if err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, s.Store.SetIssueStatus(n, in.Status)
	}
	n, err := strconv.ParseInt(rest, 10, 64)
	if err != nil {
		return nil, err
	}
	i, err := s.Store.Issue(n)
	if err != nil {
		return nil, errCode(404, "no such issue")
	}
	resp, dec := viewResponse(i.Resp)
	return map[string]any{"issue": i, "req": proxy.Latin1(i.Req), "resp": resp, "decoded": dec}, nil
}

func (s *Server) oastHandler(_ http.ResponseWriter, r *http.Request) (any, error) {
	if r.Method == "POST" {
		in, err := body[oast.Config](r)
		if err != nil {
			return nil, err
		}
		if err := s.OAST.Start(in); err != nil {
			return nil, err
		}
		if err := s.Store.Put("oast", in); err != nil {
			return nil, err
		}
	}
	return map[string]any{"config": s.OAST.Config(), "hits": s.OAST.Hits()}, nil
}

// oastPayload makes a unique address for a payload the tester places by hand.
func (s *Server) oastPayload(_ http.ResponseWriter, r *http.Request) (any, error) {
	if r.Method != "POST" {
		return nil, errCode(405, "use POST")
	}
	u, _ := s.OAST.NewURL("manual payload")
	if u == "" {
		return nil, errors.New("turn the out-of-band server on first")
	}
	return map[string]string{"url": u}, nil
}

// ---- intruder (streams results as they arrive) ----

func (s *Server) handleIntruder(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	var a intruder.Attack
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<20)).Decode(&a); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if a.Target.Host == "" {
		writeJSON(w, 400, map[string]string{"error": "set a target host"})
		return
	}
	where := "/"
	if q, err := httpmsg.ParseRequest(proxy.FromLatin1(intruder.Unmarked(a.Template))); err == nil {
		where = q.Path()
	}
	if !s.Scope().Contains(a.Target, where) {
		writeJSON(w, 403, map[string]string{"error": a.Target.Origin() + where + " is not in scope: add it before starting an attack", "code": "scope"})
		return
	}
	plan, err := intruder.Prepare(a)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	enc := json.NewEncoder(w)
	id := s.attacks.start()
	_ = enc.Encode(map[string]any{"total": plan.Total, "attack": id})
	fl.Flush()
	ctx := r.Context()
	var mu sync.Mutex
	plan.Run(ctx, s.Client, proxy.FromLatin1, func(res *intruder.Result) {
		s.attacks.keep(id, res)
		mu.Lock()
		defer mu.Unlock()
		_ = enc.Encode(res)
		fl.Flush()
	})
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	is, err := s.Store.Issues(true)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	scan.SortIssues(is)
	format := r.URL.Query().Get("format")
	b, ct, name, err := report.Build(is, format)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", "attachment; filename="+name)
	_, _ = w.Write(b)
}

func (s *Server) curl(_ http.ResponseWriter, r *http.Request) (any, error) {
	in, err := body[struct {
		Origin string `json:"origin"`
		Raw    string `json:"raw"`
	}](r)
	if err != nil {
		return nil, err
	}
	req, err := httpmsg.ParseRequest(proxy.FromLatin1(in.Raw))
	if err != nil {
		return nil, err
	}
	var hs [][2]string
	for _, h := range req.Headers {
		hs = append(hs, [2]string{h.Name, h.Value})
	}
	return map[string]string{"curl": tools.Curl(in.Origin, req.Method, req.Target, hs, req.Body)}, nil
}

func (s *Server) csrf(_ http.ResponseWriter, r *http.Request) (any, error) {
	in, err := body[struct {
		Origin string `json:"origin"`
		Raw    string `json:"raw"`
	}](r)
	if err != nil {
		return nil, err
	}
	req, err := httpmsg.ParseRequest(proxy.FromLatin1(in.Raw))
	if err != nil {
		return nil, err
	}
	poc, err := tools.CSRFPoC(in.Origin+req.Path(), req.Method, req.Headers.Get("Content-Type"), req.Body)
	if err != nil {
		return nil, err
	}
	return map[string]string{"html": poc}, nil
}
