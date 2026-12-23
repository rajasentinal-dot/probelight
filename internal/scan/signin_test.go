package scan

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/session"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

// loginApp keeps everything of interest behind a login. Knobs make it drop
// sessions the way real apps do.
type loginApp struct {
	mu        sync.Mutex
	sessions  map[string]string // id -> csrf token
	n         int
	uses      int
	dropEvery int  // end every session after this many signed-in requests
	silent    bool // signed-out visitors get a 200 guest page, not a redirect
	noLogins  bool
	logins    int
	failed    int
	hits      map[string]int
	*httptest.Server
}

func newLoginApp(t *testing.T) *loginApp {
	a := &loginApp{sessions: map[string]string{}, hits: map[string]int{}}
	a.Server = httptest.NewServer(a)
	t.Cleanup(a.Close)
	return a
}

func (a *loginApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r.ParseForm()
	a.hits[r.Method+" "+r.URL.Path]++
	w.Header().Set("Content-Type", "text/html")
	newSession := func() string {
		a.n++
		a.logins++
		id := fmt.Sprintf("s%d", a.n)
		a.sessions[id] = fmt.Sprintf("tok+%d==", a.n) // needs HTML and URL escaping done right
		return id
	}
	switch r.URL.Path {
	case "/login":
		if r.Method == "POST" {
			c, _ := r.Cookie("pre")
			if c == nil || r.Form.Get("csrf") != "pre&"+c.Value {
				w.WriteHeader(403)
				return
			}
			if a.noLogins || r.Form.Get("email") != "tester" || r.Form.Get("pw") != "s3cret&+" || r.Form.Get("go") != "1" {
				a.failed++
			} else {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: newSession(), Path: "/"})
				http.Redirect(w, r, "/app/", 302)
				return
			}
		}
		http.SetCookie(w, &http.Cookie{Name: "pre", Value: "x1", Path: "/"})
		fmt.Fprint(w, `<form method=post><input type=hidden name=csrf value="pre&amp;x1"><input name=email><input type=password name=pw><button name=go value=1>Go</button></form>`)
		return
	case "/api/login":
		var in struct{ User, Pass string }
		json.NewDecoder(r.Body).Decode(&in)
		if in.User != "tester" || in.Pass != "s3cret&+" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprintf(w, `{"data":{"token":%q}}`, newSession())
		return
	case "/":
		fmt.Fprint(w, `<a href="/app/">app</a> <a href="/login">log in</a>`)
		return
	}
	id := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if c, err := r.Cookie("sid"); err == nil {
		id = c.Value
	}
	csrf, ok := a.sessions[id]
	if ok {
		if a.uses++; a.dropEvery > 0 && a.uses%a.dropEvery == 0 {
			a.sessions = map[string]string{}
		}
	}
	if !ok {
		if a.silent {
			fmt.Fprint(w, "<p>Hello guest</p>")
		} else {
			http.Redirect(w, r, "/login?next="+r.URL.Path, 302)
		}
		return
	}
	switch r.URL.Path {
	case "/app/":
		fmt.Fprint(w, `<p>Welcome</p><a href="/app/search?a=1&amp;q=x">s</a><a href="/app/safe?q=x">s</a><a href="/app/form">f</a>
			<a href="/app/admin">admin</a><a href="/app/leave">bye</a><a href="/logout">Sign out</a><a href="/app/password">pw</a>`)
	case "/app/search":
		if r.Form.Get("a") != "1" {
			return
		}
		fmt.Fprintf(w, "<p>Results for %s</p>", r.Form.Get("q"))
	case "/app/safe":
		fmt.Fprintf(w, "<p>Results for %s</p>", html.EscapeString(r.Form.Get("q")))
	case "/app/form":
		if r.Method == "POST" {
			if r.PostForm.Get("csrf_token") != csrf {
				w.WriteHeader(403)
				return
			}
			fmt.Fprintf(w, "<p>Saved %s</p>", r.PostForm.Get("note"))
			return
		}
		fmt.Fprintf(w, `<form method=post action="/app/form"><input type=hidden name=csrf_token value="%s"><input name=note></form>`, html.EscapeString(csrf))
	case "/app/admin":
		w.WriteHeader(403)
	case "/app/password":
		fmt.Fprint(w, `<form method=post action="/app/password"><input type=password name=new_password></form>`)
	case "/app/leave", "/logout":
		delete(a.sessions, id)
		fmt.Fprint(w, "<p>bye</p>")
	default:
		w.WriteHeader(404)
	}
}

func (a *loginApp) formConfig() session.Config {
	return session.Config{Enabled: true, Mode: session.ModeForm, LoginURL: a.URL + "/login", Username: "tester", Password: "s3cret&+"}
}

func runScan(t *testing.T, a *loginApp, cfg session.Config, path string) (Progress, []string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "p.plproj"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := NewEngine(sender.New(), st, nil)
	tgt, _, _ := sender.TargetFromURL(a.URL)
	e.Scope = func() store.Scope { return store.Scope{{Host: tgt.Host, Port: tgt.Port}} }
	e.SignIn = func() session.Config { return cfg }
	if err := e.Start(tgt, path, Options{Crawl: true, Active: true, SignIn: cfg.Enabled}); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(60 * time.Second); e.Running(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("scan did not finish: %+v", e.Progress())
		}
	}
	is, _ := st.Issues(false)
	var out []string
	for _, i := range is {
		if i.Severity == "high" || i.Severity == "medium" {
			out = append(out, i.Type+" "+i.Method+" "+i.Path+" "+i.Param)
		}
	}
	return e.Progress(), out
}

// The two flaws behind the login, and nothing else.
func wantBoth(t *testing.T, got []string) {
	t.Helper()
	want := map[string]bool{"reflected-xss GET /app/search query q": true, "reflected-xss POST /app/form body note": true}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected finding: %s", g)
		}
		delete(want, g)
	}
	for w := range want {
		t.Errorf("missed: %s", w)
	}
}

func TestSignedOutScanMissesWhatIsBehindTheLogin(t *testing.T) {
	a := newLoginApp(t)
	if _, got := runScan(t, a, session.Config{}, "/"); len(got) != 0 {
		t.Errorf("got %v", got)
	}
}

func TestSignedInScan(t *testing.T) {
	a := newLoginApp(t)
	p, got := runScan(t, a, a.formConfig(), "/")
	if p.Phase != "done" {
		t.Fatalf("%+v", p)
	}
	wantBoth(t, got)
	if a.hits["GET /logout"] != 0 || a.hits["POST /app/password"] != 0 || a.failed != 0 {
		t.Errorf("harmful requests were sent: %v, failed logins %d", a.hits, a.failed)
	}
	if !strings.Contains(strings.Join(p.Skipped, "\n"), "/app/leave (ends the session)") {
		t.Errorf("the hidden sign-out was not recognised: %v", p.Skipped)
	}
	if a.hits["GET /app/leave"] > 3 {
		t.Errorf("/app/leave was requested %d times", a.hits["GET /app/leave"])
	}
}

func TestSignedInScanSurvivesDroppedSessions(t *testing.T) {
	for _, silent := range []bool{false, true} {
		t.Run(fmt.Sprintf("silent=%v", silent), func(t *testing.T) {
			a := newLoginApp(t)
			a.dropEvery, a.silent = 150, silent
			cfg := a.formConfig()
			if silent {
				cfg.CheckURL, cfg.InText = a.URL+"/app/", "Welcome"
			}
			p, got := runScan(t, a, cfg, "/")
			if p.Phase != "done" || p.SignIns < 4 {
				t.Errorf("%+v", p)
			}
			wantBoth(t, got)
			if a.failed != 0 {
				t.Errorf("%d failed logins", a.failed)
			}
		})
	}
}

func TestSignInWithAPIToken(t *testing.T) {
	a := newLoginApp(t)
	p, got := runScan(t, a, session.Config{Enabled: true, Mode: session.ModeRequest, LoginURL: a.URL + "/api/login",
		Username: "tester", Password: "s3cret&+", Body: `{"user":"{{username}}","pass":"{{password}}"}`}, "/app/")
	if p.Phase != "done" {
		t.Fatalf("%+v", p)
	}
	wantBoth(t, got)
}

func TestWrongPasswordFailsOnce(t *testing.T) {
	a := newLoginApp(t)
	cfg := a.formConfig()
	cfg.Password = "wrong"
	p, _ := runScan(t, a, cfg, "/")
	if p.Phase != "failed" || !strings.Contains(p.Message, "password is probably wrong") || a.failed != 1 {
		t.Errorf("failed logins %d, %+v", a.failed, p)
	}
}

func TestAccountLockedDuringScanStopsQuickly(t *testing.T) {
	a := newLoginApp(t)
	a.dropEvery = 100
	go func() {
		for {
			time.Sleep(time.Millisecond)
			a.mu.Lock()
			if a.logins > 0 {
				a.noLogins = true
				a.mu.Unlock()
				return
			}
			a.mu.Unlock()
		}
	}()
	p, _ := runScan(t, a, a.formConfig(), "/")
	if p.Phase != "failed" || a.failed != 2 {
		t.Errorf("failed logins %d, %+v", a.failed, p)
	}
}

func TestSuppliedSession(t *testing.T) {
	a := newLoginApp(t)
	a.sessions["mine"] = "tok"
	cfg := session.Config{Enabled: true, Mode: session.ModeManual, LoginURL: a.URL, Cookie: "sid=mine", Avoid: "/app/leave"}
	p, got := runScan(t, a, cfg, "/app/")
	if p.Phase != "done" {
		t.Fatalf("%+v", p)
	}
	wantBoth(t, got)

	// The same session, now ended by the target part way through.
	a.sessions["mine"] = "tok"
	a.uses, a.dropEvery = 0, 100
	p, _ = runScan(t, a, cfg, "/app/")
	if p.Phase != "failed" || !strings.Contains(p.Message, "Paste a new one") {
		t.Errorf("%+v", p)
	}
	// And one that never worked.
	cfg.Cookie = "sid=stale"
	if p, _ = runScan(t, a, cfg, "/app/"); p.Phase != "failed" || p.Pages != 0 {
		t.Errorf("%+v", p)
	}
}
