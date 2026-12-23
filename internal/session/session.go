package session

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

// maxSignIns bounds one scan, so that an app that drops every session at once
// is not flooded with sign-ins.
const maxSignIns = 200

// errRejected marks a sign-in the target answered and refused. It is retried
// less than a network error, because repeated failures can lock the account.
var errRejected = errors.New("sign-in was not accepted")

type page struct {
	t      sender.Target
	target string // path and query
}

func (p page) url() *url.URL {
	u, err := url.Parse(p.t.Origin() + p.target)
	if err != nil {
		u = &url.URL{Scheme: p.t.Scheme(), Host: p.t.HostHeader(), Path: "/"}
	}
	return u
}

func (p page) path() string { return pathOf(p.target) }

func pathOf(s string) string {
	s, _, _ = strings.Cut(s, "?")
	if s == "" {
		return "/"
	}
	return s
}

func pageOf(raw string) (page, error) {
	t, u, err := sender.TargetFromURL(raw)
	if err != nil {
		return page{}, err
	}
	return page{t, u.RequestURI()}, nil
}

// state is one generation: everything obtained by one sign-in.
type state struct {
	gen     int
	jar     *cookiejar.Jar
	headers httpmsg.Headers // sent only to the origin being scanned
	tokens  map[tokenKey]tokenVal
}

type Session struct {
	client *sender.Client
	cfg    Config
	scope  store.Scope
	start  page
	extra  httpmsg.Headers // manual mode

	// OnSignIn is called after every successful sign-in with their number.
	OnSignIn func(n int)

	mu         sync.Mutex
	st         *state
	loginPaths map[string]bool // origin+path of login pages
	submitPath string          // origin+path that receives the credentials
	quiet      map[string]bool // refused although the session is live
	enders     map[string]bool // requests that end the session
	skipped    map[string]bool
	lost       error

	verifyMu    sync.Mutex // serialises checks and sign-ins
	lastChecked time.Time
	check       checker
}

// Info describes how the session was verified.
type Info struct {
	CheckURL string `json:"checkUrl"`
	How      string `json:"how"`
}

func New(c *sender.Client, cfg Config, scope store.Scope, t sender.Target, path string) (*Session, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if path == "" {
		path = "/"
	}
	s := &Session{client: c, cfg: cfg, scope: scope, start: page{t, path}, OnSignIn: func(int) {},
		loginPaths: map[string]bool{}, quiet: map[string]bool{}, enders: map[string]bool{}, skipped: map[string]bool{}}
	if cfg.Mode == ModeManual {
		if site, _ := pageOf(cfg.LoginURL); site.t != t {
			return nil, fmt.Errorf("the session you supplied is for %s, so it is not sent to %s", site.t.Origin(), t.Origin())
		}
		s.extra, _ = parseHeaders(cfg.Headers)
	} else {
		p, _ := pageOf(cfg.LoginURL)
		s.loginPaths[p.t.Origin()+p.path()] = true
	}
	return s, nil
}

// allowed limits the sign-in to the login address the tester gave and to
// hosts in scope, so that credentials cannot be led elsewhere.
func (s *Session) allowed(p page) bool {
	if s.cfg.Mode != ModeManual {
		if l, err := pageOf(s.cfg.LoginURL); err == nil && l.t == p.t {
			return true
		}
	}
	return s.scope.Contains(p.t, p.path())
}

// Start signs in for the first time and works out how to tell a live session
// from a dead one. It fails when it cannot, because a scan that only believes
// it is signed in gives false assurance.
func (s *Session) Start(ctx context.Context) (Info, error) {
	s.verifyMu.Lock()
	defer s.verifyMu.Unlock()
	st, landing, err := s.signIn(ctx)
	if err != nil {
		return Info{}, err
	}
	info, err := s.calibrate(ctx, st, landing)
	if err != nil {
		return Info{}, err
	}
	s.mu.Lock()
	st.gen = 1
	s.st = st
	s.mu.Unlock()
	s.lastChecked = time.Now()
	s.OnSignIn(1)
	return info, nil
}

// ---- signing in ----

func (s *Session) signIn(ctx context.Context) (*state, page, error) {
	jar, _ := cookiejar.New(nil)
	st := &state{jar: jar, tokens: map[tokenKey]tokenVal{}}
	switch s.cfg.Mode {
	case ModeManual:
		var cs []*http.Cookie
		v := strings.TrimSpace(s.cfg.Cookie)
		if len(v) > 7 && strings.EqualFold(v[:7], "cookie:") {
			v = v[7:]
		}
		for _, p := range strings.Split(v, ";") {
			if n, val, ok := strings.Cut(strings.TrimSpace(p), "="); ok && n != "" {
				cs = append(cs, &http.Cookie{Name: n, Value: val, Path: "/"})
			}
		}
		jar.SetCookies(s.start.url(), cs)
		st.headers = append(st.headers, s.extra...)
		return st, s.start, nil
	case ModeRequest:
		return s.signInRequest(ctx, st)
	}
	return s.signInForm(ctx, st)
}

func (s *Session) signInForm(ctx context.Context, st *state) (*state, page, error) {
	at, _ := pageOf(s.cfg.LoginURL)
	at, resp, err := s.follow(ctx, st, at, newRequest("GET", at.target))
	if err != nil {
		return nil, at, fmt.Errorf("opening the login page: %w", err)
	}
	if resp.Status >= 400 {
		return nil, at, fmt.Errorf("the login page answered with status %d", resp.Status)
	}
	f := loginForm(parseForms(at.url(), resp.Decoded()), s.cfg.PassField)
	if f == nil {
		return nil, at, fmt.Errorf("no login form was found at %s. If the page builds its form with JavaScript, use the login API or a session from your browser instead", at.url())
	}
	vals, ok := f.fill(s.cfg)
	if !ok {
		return nil, at, errors.New("the username field of the login form was not recognised: set the field names")
	}
	to, err := pageOf(f.action)
	if err != nil {
		return nil, at, fmt.Errorf("the login form has an unusable address: %w", err)
	}
	if !s.allowed(to) {
		return nil, at, fmt.Errorf("the login form sends the password to %s, which is not in scope", to.t.Origin())
	}
	if f.method != "POST" {
		return nil, at, errors.New("the login form would put the password in the URL (method GET), so it was not submitted")
	}
	r := newRequest("POST", to.target)
	r.Headers.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Headers.Set("Origin", at.t.Origin())
	r.Headers.Set("Referer", at.url().String())
	r.Body = []byte(vals.Encode())
	s.mu.Lock()
	s.loginPaths[at.t.Origin()+at.path()] = true
	s.submitPath = to.t.Origin() + to.path()
	s.mu.Unlock()

	end, resp, err := s.follow(ctx, st, to, r)
	if err != nil {
		return nil, at, fmt.Errorf("submitting the login form: %w", err)
	}
	if resp.Status == 429 || resp.Status >= 500 {
		return nil, end, fmt.Errorf("the login answered with status %d", resp.Status)
	}
	body := resp.Decoded()
	if g := loginForm(parseForms(end.url(), body), s.cfg.PassField); g != nil && actionKey(g.action) == actionKey(f.action) {
		return nil, end, fmt.Errorf("%w: the login form came back, so the username or password is probably wrong", errRejected)
	}
	if resp.Status >= 400 {
		return nil, end, fmt.Errorf("%w: the login answered with status %d", errRejected, resp.Status)
	}
	if reSecondStep.Match(body) && hasTextInput(parseForms(end.url(), body)) {
		return nil, end, fmt.Errorf("%w: the app asked for a second step such as a one-time code. Sign in with your browser and use that session instead", errRejected)
	}
	return st, end, nil
}

var reSecondStep = regexp.MustCompile(`(?i)one[- ]time (code|password|passcode)|two[- ]factor|2fa|verification code|authenticator app|autocomplete=["']?one-time-code`)

func hasTextInput(fs []form) bool {
	for _, f := range fs {
		if f.method != "POST" {
			continue
		}
		for _, x := range f.fields {
			switch x.kind {
			case "text", "number", "tel":
				return true
			}
		}
	}
	return false
}

var tokenFields = []string{"token", "access_token", "accessToken", "jwt", "data.token", "data.access_token", "data.accessToken", "authentication.token", "result.token", "id_token"}

func (s *Session) signInRequest(ctx context.Context, st *state) (*state, page, error) {
	at, _ := pageOf(s.cfg.LoginURL)
	r := newRequest("POST", at.target)
	var ct string
	r.Body, ct = s.cfg.fillBody()
	r.Headers.Set("Content-Type", ct)
	r.Headers.Set("Accept", "application/json, */*")
	s.mu.Lock()
	s.submitPath = at.t.Origin() + at.path()
	s.mu.Unlock()
	end, resp, err := s.follow(ctx, st, at, r)
	if err != nil {
		return nil, at, fmt.Errorf("calling the login API: %w", err)
	}
	if resp.Status == 429 || resp.Status >= 500 {
		return nil, at, fmt.Errorf("the login API answered with status %d", resp.Status)
	}
	if resp.Status >= 400 {
		return nil, at, fmt.Errorf("%w: the login API answered with status %d", errRejected, resp.Status)
	}
	fields := tokenFields
	if s.cfg.TokenField != "" {
		fields = []string{s.cfg.TokenField}
	}
	for _, f := range fields {
		if tok := jsonField(resp.Decoded(), f); tok != "" && !strings.ContainsAny(tok, "\r\n") {
			st.headers.Set("Authorization", "Bearer "+tok)
			break
		}
	}
	if len(st.headers) == 0 {
		if s.cfg.TokenField != "" {
			return nil, at, fmt.Errorf("%w: the reply has no text at %q", errRejected, s.cfg.TokenField)
		}
		if len(st.jar.Cookies(s.start.url())) == 0 {
			return nil, at, fmt.Errorf("%w: the reply has neither a token nor a cookie for %s. Set the token field if the token has an unusual name", errRejected, s.start.t.Origin())
		}
	}
	if end.t != s.start.t || end.path() == at.path() {
		end = s.start
	}
	return st, end, nil
}

func newRequest(method, target string) *httpmsg.Request {
	r := &httpmsg.Request{Method: method, Target: target, Proto: "HTTP/1.1"}
	r.Headers.Set("Accept", "text/html,*/*")
	return r
}

// fetch sends one request in state st and keeps the cookies it sets.
func (s *Session) fetch(ctx context.Context, st *state, p page, r *httpmsg.Request) (*httpmsg.Response, error) {
	r = r.Clone()
	r.Target = p.target
	r.Headers.Set("Host", p.t.HostHeader())
	if st != nil {
		s.apply(st, p.t, r, nil)
	}
	r.FixLength()
	res, err := s.client.Send(ctx, p.t, r.Bytes(), false)
	if err != nil {
		return nil, err
	}
	if st != nil {
		st.jar.SetCookies(p.url(), setCookies(res.Resp))
	}
	return res.Resp, nil
}

// follow sends r and follows redirects as a browser does.
func (s *Session) follow(ctx context.Context, st *state, p page, r *httpmsg.Request) (page, *httpmsg.Response, error) {
	for range 10 {
		if !s.allowed(p) {
			return p, nil, fmt.Errorf("the sign-in leads to %s, which is not in scope", p.t.Origin())
		}
		resp, err := s.fetch(ctx, st, p, r)
		if err != nil {
			return p, nil, err
		}
		next, ok := redirect(p, resp)
		if !ok {
			return p, resp, nil
		}
		if resp.Status == 307 || resp.Status == 308 {
			if next.t != p.t && len(r.Body) > 0 {
				return p, nil, fmt.Errorf("the login would forward the password to %s, so it was stopped", next.t.Origin())
			}
		} else {
			r = newRequest("GET", next.target)
		}
		p = next
	}
	return p, nil, errors.New("too many redirects")
}

func redirect(p page, resp *httpmsg.Response) (page, bool) {
	loc := resp.Headers.Get("Location")
	switch resp.Status {
	case 301, 302, 303, 307, 308:
	default:
		return page{}, false
	}
	if loc == "" {
		return page{}, false
	}
	u, err := p.url().Parse(loc)
	if err != nil {
		return page{}, false
	}
	u.Fragment = ""
	n, err := pageOf(u.String())
	return n, err == nil
}

func setCookies(r *httpmsg.Response) []*http.Cookie {
	vs := r.Headers.Values("Set-Cookie")
	if len(vs) == 0 {
		return nil
	}
	return (&http.Response{Header: http.Header{"Set-Cookie": vs}}).Cookies()
}

// ---- telling a live session from a dead one ----

type verdict int

const (
	unknown verdict = iota
	live
	dead
)

type checker struct {
	page  page
	judge func(*httpmsg.Response) verdict
}

func transient(r *httpmsg.Response) bool { return r.Status == 429 || r.Status >= 500 }

type signature struct {
	status int
	loc    string
}

func signatureOf(p page, r *httpmsg.Response) signature {
	sig := signature{status: r.Status}
	if n, ok := redirect(p, r); ok {
		sig.loc = n.t.Origin() + n.path()
	}
	return sig
}

var reSignOutText = regexp.MustCompile(`(?i)\b(log|sign)[\s_-]?(out|off)\b`)

// calibrate requests a page with and without the session and keeps the first
// clear difference.
func (s *Session) calibrate(ctx context.Context, st *state, landing page) (Info, error) {
	cands := []page{s.start}
	if s.cfg.CheckURL != "" {
		p, _ := pageOf(s.cfg.CheckURL)
		cands = []page{p}
	} else if landing != s.start {
		cands = append(cands, landing)
	}
	var lastErr error
	for _, p := range cands {
		if !s.allowed(p) {
			lastErr = fmt.Errorf("the check page %s is not in scope", p.url())
			continue
		}
		out, err := s.fetch(ctx, nil, p, newRequest("GET", p.target))
		if err != nil {
			return Info{}, fmt.Errorf("opening the check page: %w", err)
		}
		in, err := s.fetch(ctx, st, p, newRequest("GET", p.target))
		if err != nil {
			return Info{}, fmt.Errorf("opening the check page: %w", err)
		}
		if transient(in) || transient(out) {
			lastErr = fmt.Errorf("the check page %s answered with status %d", p.url(), max(in.Status, out.Status))
			continue
		}
		judge, how := s.compare(p, in, out)
		if judge == nil {
			continue
		}
		s.check = checker{p, judge}
		return Info{p.url().String(), how}, nil
	}
	if lastErr != nil {
		return Info{}, lastErr
	}
	if s.cfg.InText != "" || s.cfg.OutText != "" {
		return Info{}, fmt.Errorf("%w: the signed-in and signed-out text you set did not tell the two apart on %s", errRejected, cands[0].url())
	}
	if s.cfg.Mode == ModeManual {
		return Info{}, fmt.Errorf("%w: %s looks the same with and without the session you supplied. It may have expired, or the page may be public: set a check page that needs a login", errRejected, cands[0].url())
	}
	return Info{}, fmt.Errorf("signed in, but %s looks the same signed out, so a dropped session would go unnoticed. Set a check page that needs a login, such as the account page", cands[len(cands)-1].url())
}

func (s *Session) compare(p page, in, out *httpmsg.Response) (func(*httpmsg.Response) verdict, string) {
	text := func(r *httpmsg.Response) string { return string(r.Decoded()) }
	yes := func(b bool) verdict {
		if b {
			return live
		}
		return dead
	}
	if s.cfg.InText != "" || s.cfg.OutText != "" {
		judge := func(r *httpmsg.Response) verdict {
			b := text(r)
			switch {
			case s.cfg.OutText != "" && strings.Contains(b, s.cfg.OutText):
				return dead
			case s.cfg.InText != "":
				return yes(strings.Contains(b, s.cfg.InText))
			}
			return live
		}
		if judge(in) == live && judge(out) == dead {
			return judge, "the text you set"
		}
		return nil, ""
	}
	a, b := signatureOf(p, in), signatureOf(p, out)
	if a != b {
		if in.Status >= 400 || s.isLogin(a.loc) {
			return nil, "" // the session is worse than none: it was not accepted
		}
		s.mu.Lock()
		if b.loc != "" {
			s.loginPaths[b.loc] = true
		}
		s.mu.Unlock()
		how := fmt.Sprintf("status %d signed in, %d signed out", a.status, b.status)
		if a.status == b.status {
			how = "the page redirects elsewhere when signed out"
		}
		return func(r *httpmsg.Response) verdict { return yes(signatureOf(p, r) == a) }, how
	}
	if in.Status >= 400 {
		return nil, ""
	}
	ti, to := text(in), text(out)
	if reSignOutText.MatchString(ti) && !reSignOutText.MatchString(to) {
		return func(r *httpmsg.Response) verdict { return yes(reSignOutText.MatchString(text(r))) }, "a sign-out link that only appears when signed in"
	}
	if rePasswordInput.MatchString(to) && !rePasswordInput.MatchString(ti) {
		return func(r *httpmsg.Response) verdict { return yes(!rePasswordInput.MatchString(text(r))) }, "a login form that only appears when signed out"
	}
	if u := s.cfg.Username; len(u) >= 3 && strings.Contains(ti, u) && !strings.Contains(to, u) {
		return func(r *httpmsg.Response) verdict { return yes(strings.Contains(text(r), u)) }, "the username, which only appears when signed in"
	}
	return nil, ""
}

var rePasswordInput = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password`)

func (s *Session) isLogin(loc string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return loc != "" && s.loginPaths[loc]
}

// Gen is the current generation. Work whose generation changed before it was
// verified must be repeated.
func (s *Session) Gen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st.gen
}

// Verify checks that generation gen is still signed in and signs in again if
// not. An error means the session is lost and the scan cannot go on.
func (s *Session) Verify(ctx context.Context, gen int) error {
	asked := time.Now()
	s.verifyMu.Lock()
	defer s.verifyMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	st, lost := s.st, s.lost
	s.mu.Unlock()
	if lost != nil {
		return lost
	}
	if st.gen != gen || s.lastChecked.After(asked) {
		return nil // someone else signed in, or checked after this work ended
	}
	for try := range 3 {
		began := time.Now()
		resp, err := s.fetch(ctx, st, s.check.page, newRequest("GET", s.check.page.target))
		if err == nil && !transient(resp) {
			if s.check.judge(resp) == live {
				s.lastChecked = began
				return nil
			}
			return s.renew(ctx, st)
		}
		if !pause(ctx, time.Duration(try+1)*500*time.Millisecond) {
			return ctx.Err()
		}
	}
	// The target is failing, which says nothing about the session.
	return nil
}

func (s *Session) renew(ctx context.Context, old *state) error {
	fail := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.mu.Lock()
		s.lost = err
		s.mu.Unlock()
		return err
	}
	if s.cfg.Mode == ModeManual {
		return fail(errors.New("the session you supplied has ended. Paste a new one and start the scan again"))
	}
	if old.gen >= maxSignIns {
		return fail(fmt.Errorf("the target ended the session %d times, so the scan was stopped", maxSignIns))
	}
	var err error
	rejected := 0
	for try := range 4 {
		if try > 0 && !pause(ctx, time.Duration(try)*2*time.Second) {
			return ctx.Err()
		}
		var st *state
		if st, _, err = s.signIn(ctx); err == nil {
			began := time.Now()
			var resp *httpmsg.Response
			if resp, err = s.fetch(ctx, st, s.check.page, newRequest("GET", s.check.page.target)); err == nil {
				switch {
				case transient(resp):
					err = fmt.Errorf("the check page answered with status %d", resp.Status)
				case s.check.judge(resp) == live:
					s.refreshTokens(ctx, st, old)
					st.gen = old.gen + 1
					s.mu.Lock()
					s.st = st
					s.mu.Unlock()
					s.lastChecked = began
					s.OnSignIn(st.gen)
					return nil
				default:
					err = errRejected
				}
			}
		}
		if errors.Is(err, errRejected) {
			if rejected++; rejected == 2 {
				break
			}
		}
	}
	return fail(fmt.Errorf("the session ended and signing in again failed: %w", err))
}

// refreshTokens reloads the pages that supplied anti-CSRF tokens, since the
// old tokens died with the old session.
func (s *Session) refreshTokens(ctx context.Context, st, old *state) {
	s.mu.Lock()
	src := map[page]bool{}
	for _, v := range old.tokens {
		if len(src) < 20 {
			src[v.source] = true
		}
	}
	s.mu.Unlock()
	for p := range src {
		if resp, err := s.fetch(ctx, st, p, newRequest("GET", p.target)); err == nil {
			learnTokens(st.tokens, p, resp)
		}
	}
}

func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ---- requests made by the scan ----

// Probe says which part of a request carries a payload. That part is left
// alone when the session is applied.
type Probe struct{ Kind, Name, Payload string }

// Send applies the session to req and sends it. When the answer looks signed
// out, the session is checked and, if it was dropped, renewed, and the request
// is sent once more. probe is nil for ordinary page visits. The returned
// request is the one that was sent.
func (s *Session) Send(ctx context.Context, t sender.Target, req *httpmsg.Request, probe *Probe) (*sender.Result, *httpmsg.Request, error) {
	for try := 0; ; try++ {
		s.mu.Lock()
		st := s.st
		s.mu.Unlock()
		r := req.Clone()
		s.apply(st, t, r, probe)
		res, err := s.client.Send(ctx, t, r.Bytes(), false)
		if err != nil {
			return nil, r, err
		}
		// A payload in a cookie replaces the session itself, so its answer
		// says nothing about the session and must not change it.
		if probe != nil && probe.Kind == "cookie" {
			return res, r, nil
		}
		s.observe(st, page{t, r.Target}, res.Resp, probe)
		if try > 0 || !s.suspicious(t, r, res.Resp) {
			return res, r, nil
		}
		if err := s.Verify(ctx, st.gen); err != nil {
			return nil, r, err
		}
		if s.Gen() == st.gen {
			// Signed in and still refused: this user may not see the page.
			s.mu.Lock()
			s.quiet[reqKey(t, r)] = true
			s.mu.Unlock()
			return res, r, nil
		}
	}
}

func reqKey(t sender.Target, r *httpmsg.Request) string {
	return r.Method + " " + t.Origin() + r.Path()
}

func (s *Session) suspicious(t sender.Target, r *httpmsg.Request, resp *httpmsg.Response) bool {
	s.mu.Lock()
	skip := s.quiet[reqKey(t, r)] || s.loginPaths[t.Origin()+r.Path()]
	s.mu.Unlock()
	if skip {
		return false
	}
	if resp.Status == 401 || resp.Status == 403 {
		return true
	}
	if n, ok := redirect(page{t, r.Target}, resp); ok {
		return s.isLogin(n.t.Origin() + n.path())
	}
	return isHTML(resp) && rePasswordInput.Match(resp.Decoded())
}

// observe keeps cookies and tokens from an answer, unless the session was
// renewed meanwhile: a late answer to the old session must not overwrite it.
func (s *Session) observe(st *state, p page, resp *httpmsg.Response, probe *Probe) {
	cs := setCookies(resp)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st != st {
		return
	}
	if probe != nil {
		// During an attack only follow the rotation of cookies the session
		// already has, never a value that a payload planted.
		have := map[string]bool{}
		for _, c := range st.jar.Cookies(p.url()) {
			have[c.Name] = true
		}
		keep := cs[:0]
		for _, c := range cs {
			v := unescape(c.Value)
			if have[c.Name] && (probe.Payload == "" || !strings.Contains(c.Value, probe.Payload) && !strings.Contains(v, probe.Payload)) {
				keep = append(keep, c)
			}
		}
		cs = keep
	}
	if len(cs) > 0 {
		st.jar.SetCookies(p.url(), cs)
	}
	if probe == nil {
		learnTokens(st.tokens, p, resp)
	}
}

func unescape(v string) string {
	if u, err := url.QueryUnescape(v); err == nil {
		return u
	}
	return v
}

func (s *Session) apply(st *state, t sender.Target, r *httpmsg.Request, probe *Probe) {
	is := func(kind, name string) bool {
		return probe != nil && probe.Kind == kind && strings.EqualFold(probe.Name, name)
	}
	p := page{t, r.Target}
	fresh := st.jar.Cookies(p.url())
	before := map[string]string{}
	for _, h := range r.Headers.Values("Cookie") {
		for _, c := range strings.Split(h, ";") {
			n, v, _ := strings.Cut(strings.TrimSpace(c), "=")
			before[n] = v
		}
	}
	if len(fresh) > 0 {
		var pairs []string
		at := map[string]int{}
		for _, h := range r.Headers.Values("Cookie") {
			for _, c := range strings.Split(h, ";") {
				if c = strings.TrimSpace(c); c != "" {
					n, _, _ := strings.Cut(c, "=")
					at[n] = len(pairs)
					pairs = append(pairs, c)
				}
			}
		}
		for _, c := range fresh {
			if is("cookie", c.Name) {
				continue
			}
			v := c.Name + "=" + c.Value
			if c.Quoted {
				v = c.Name + `="` + c.Value + `"`
			}
			if i, ok := at[c.Name]; ok {
				pairs[i] = v
			} else {
				at[c.Name] = len(pairs)
				pairs = append(pairs, v)
			}
		}
		r.Headers.Set("Cookie", strings.Join(pairs, "; "))
	}
	if t == s.start.t {
		for _, h := range st.headers {
			if !is("header", h.Name) {
				r.Headers.Set(h.Name, h.Value)
			}
		}
	}
	// The double-submit pattern: where a captured request repeated a cookie in
	// an anti-CSRF header, the header has to follow the cookie.
	for _, h := range r.Headers {
		if !IsTokenName(h.Name) || h.Value == "" || is("header", h.Name) {
			continue
		}
		for _, c := range fresh {
			switch h.Value {
			case before[c.Name]:
				r.Headers.Set(h.Name, c.Value)
			case unescape(before[c.Name]):
				r.Headers.Set(h.Name, unescape(c.Value))
			}
		}
	}
	if r.Method == "GET" || r.Method == "HEAD" || len(r.Body) == 0 {
		return
	}
	action := t.Origin() + r.Path()
	get := func(kind string) func(string) (string, bool) {
		return func(name string) (string, bool) {
			if is(kind, name) {
				return "", false
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			v, ok := st.tokens[tokenKey{action, name}]
			return v.value, ok && !v.ambiguous
		}
	}
	if strings.HasPrefix(strings.ToLower(r.Headers.Get("Content-Type")), "application/x-www-form-urlencoded") {
		if b := replaceTokens(string(r.Body), get("body")); b != string(r.Body) {
			r.Body = []byte(b)
			r.FixLength()
		}
	}
}

// ---- requests a signed-in scan must not make ----

var (
	reSignOut     = regexp.MustCompile(`(?i)(log|sign)[-_.]?(out|off)([^a-z]|$)`)
	reEndAccount  = regexp.MustCompile(`(?i)(delete|close|deactivate|disable|remove|terminate|cancel)[-_/]?(my[-_]?|user[-_]?)?account|account[-_/](delete|close|deactivate|disable|remove|terminate|cancel)`)
	rePassParam   = regexp.MustCompile(`(?i)passw|passwd|^pwd|_pwd$|^pass[12]?$`)
	reJSONKeyPass = regexp.MustCompile(`(?i)"[^"]*(passw|pwd)[^"]*"\s*:`)
)

// Avoid returns why the scan must not send this request while signed in, or "".
func (s *Session) Avoid(t sender.Target, r *httpmsg.Request) string {
	why := s.avoid(t, r)
	if why != "" {
		s.mu.Lock()
		s.skipped[r.Method+" "+r.Path()+" ("+why+")"] = true
		s.mu.Unlock()
	}
	return why
}

func (s *Session) avoid(t sender.Target, r *httpmsg.Request) string {
	full := t.Origin() + r.Target
	for _, l := range strings.Split(s.cfg.Avoid, "\n") {
		if l = strings.TrimSpace(l); l != "" && strings.Contains(full, l) {
			return "on your list"
		}
	}
	s.mu.Lock()
	ender, submit := s.enders[reqKey(t, r)], s.submitPath
	s.mu.Unlock()
	if ender {
		return "ends the session"
	}
	write := r.Method != "GET" && r.Method != "HEAD"
	if write && submit == t.Origin()+r.Path() {
		return "is the login itself, and could lock the account"
	}
	path := r.Path()
	if u, err := url.PathUnescape(path); err == nil {
		path = u
	}
	if reSignOut.MatchString(path) {
		return "signs out"
	}
	if reEndAccount.MatchString(path) {
		return "may close the account"
	}
	params := r.Query()
	if strings.Contains(strings.ToLower(r.Headers.Get("Content-Type")), "urlencoded") {
		params += "&" + string(r.Body)
	}
	for _, p := range strings.Split(params, "&") {
		k, v, _ := strings.Cut(p, "=")
		k, _ = url.QueryUnescape(k)
		v, _ = url.QueryUnescape(v)
		if !strings.ContainsAny(v, "/ ") && reSignOut.MatchString(v) || reSignOut.MatchString(k) {
			return "signs out"
		}
		if write && rePassParam.MatchString(k) {
			return "may change a password"
		}
	}
	if write && reJSONKeyPass.Match(r.Body) {
		return "may change a password"
	}
	return ""
}

// MarkEnder records a request that was seen to end the session.
func (s *Session) MarkEnder(t sender.Target, r *httpmsg.Request) {
	s.mu.Lock()
	s.enders[reqKey(t, r)] = true
	s.mu.Unlock()
	s.Avoid(t, r)
}

// Skipped lists the requests that Avoid held back.
func (s *Session) Skipped() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.skipped))
	for k := range s.skipped {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
