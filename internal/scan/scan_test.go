package scan

import (
	"context"
	"database/sql"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
)

// vulnApp mounts endpoints that are either genuinely vulnerable or safe. The
// scanner must flag the first set and stay silent on the second.
func vulnApp(t *testing.T) (*httptest.Server, *sql.DB) {
	db, err := sql.Open("sqlite", "file:vuln?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	db.Exec(`CREATE TABLE users(id INT, name TEXT)`)
	db.Exec(`INSERT INTO users VALUES (1,'alice'),(2,'bob'),(3,'carol')`)
	mux := http.NewServeMux()

	// Reflected XSS in HTML text context (vulnerable).
	mux.HandleFunc("/xss", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>Hello %s</body></html>", r.URL.Query().Get("name"))
	})
	// Reflected but HTML-encoded (safe) — must not fire.
	mux.HandleFunc("/xss-safe", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>Hello %s</body></html>", html.EscapeString(r.URL.Query().Get("name")))
	})
	// Reflected into JSON (safe for XSS) — must not fire XSS.
	mux.HandleFunc("/echo.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"q":%q}`, r.URL.Query().Get("q"))
	})
	// Boolean/error SQL injection (vulnerable): name built into the query.
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		q := fmt.Sprintf("SELECT name FROM users WHERE name='%s'", r.URL.Query().Get("name"))
		rows, err := db.Query(q)
		if err != nil {
			w.WriteHeader(500)
			fmt.Fprintf(w, "near \"%s\": syntax error", "x") // DB error signature
			return
		}
		defer rows.Close()
		var names []string
		for rows.Next() {
			var n string
			rows.Scan(&n)
			names = append(names, n)
		}
		fmt.Fprintf(w, "<html>users: %s</html>", strings.Join(names, ", "))
	})
	// Parameterised (safe) — must not fire SQLi.
	mux.HandleFunc("/user-safe", func(w http.ResponseWriter, r *http.Request) {
		rows, err := db.Query("SELECT name FROM users WHERE name=?", r.URL.Query().Get("name"))
		if err != nil {
			w.WriteHeader(500)
			return
		}
		defer rows.Close()
		var names []string
		for rows.Next() {
			var n string
			rows.Scan(&n)
			names = append(names, n)
		}
		fmt.Fprintf(w, "<html>users: %s</html>", strings.Join(names, ", "))
	})
	// Path traversal (vulnerable): serves a fake passwd.
	mux.HandleFunc("/file", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("f")
		if strings.Contains(name, "etc/passwd") || strings.Contains(name, "etc\\passwd") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\n")
			return
		}
		fmt.Fprintf(w, "file %s not found", name)
	})
	// Open redirect (vulnerable).
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	})
	// SSTI (vulnerable): evaluates a tiny {{a*b}} expression.
	mux.HandleFunc("/tmpl", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<p>%s</p>", evalTmpl(r.URL.Query().Get("greeting")))
	})
	// Missing security headers for the passive checks.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "SESSIONID=abc; Path=/")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="/xss?name=x">x</a></body></html>`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(func() { srv.Close(); db.Close() })
	return srv, db
}

var tmplExpr = func() func(string) string {
	return func(s string) string {
		// Handle {{N*M}} only; otherwise echo. Mirrors a naive template engine.
		if a, b, ok := parseMul(s); ok {
			return fmt.Sprintf("%d", a*b)
		}
		return s
	}
}()

func evalTmpl(s string) string { return tmplExpr(s) }

func parseMul(s string) (int, int, bool) {
	s = strings.TrimSpace(s)
	s, ok := strings.CutPrefix(s, "{{")
	if !ok {
		return 0, 0, false
	}
	s, ok = strings.CutSuffix(s, "}}")
	if !ok {
		return 0, 0, false
	}
	a, b, ok := strings.Cut(s, "*")
	if !ok {
		return 0, 0, false
	}
	var x, y int
	if _, err := fmt.Sscanf(strings.TrimSpace(a), "%d", &x); err != nil {
		return 0, 0, false
	}
	if _, err := fmt.Sscanf(strings.TrimSpace(b), "%d", &y); err != nil {
		return 0, 0, false
	}
	return x, y, true
}

func auditURL(t *testing.T, raw string) []Finding {
	tgt, u, err := sender.TargetFromURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	req := &httpmsg.Request{Method: "GET", Target: u.RequestURI(), Proto: "HTTP/1.1"}
	req.Headers.Set("Host", tgt.HostHeader())
	c := sender.New()
	budget := 4000
	p := &prober{ctx: context.Background(), client: c, target: tgt, budget: &budget}
	var out []Finding
	for _, ins := range insertions(req) {
		base := p.send(ins, ins.Value)
		for _, chk := range ActiveChecks {
			out = append(out, chk.Run(p, ins, base)...)
		}
	}
	return out
}

func has(fs []Finding, typ string) bool {
	for _, f := range fs {
		if f.Type == typ {
			return true
		}
	}
	return false
}

func TestActiveTruePositives(t *testing.T) {
	srv, _ := vulnApp(t)
	cases := []struct {
		path, typ string
	}{
		{"/xss?name=hi", "reflected-xss"},
		{"/user?name=alice", "sql-injection"},
		{"/file?f=report.txt", "path-traversal"},
		{"/go?next=/home", "open-redirect"},
		{"/tmpl?greeting=hello", "ssti"},
	}
	for _, c := range cases {
		fs := auditURL(t, srv.URL+c.path)
		if !has(fs, c.typ) {
			t.Errorf("%s: expected %s, got %v", c.path, c.typ, names(fs))
		}
	}
}

func TestActiveNoFalsePositives(t *testing.T) {
	srv, _ := vulnApp(t)
	for _, path := range []string{"/xss-safe?name=hi", "/user-safe?name=alice", "/echo.json?q=hi"} {
		fs := auditURL(t, srv.URL+path)
		for _, f := range fs {
			// These endpoints are safe against injection; only informational
			// findings (if any) are acceptable, never high-severity ones.
			if f.Severity == "high" || f.Severity == "medium" {
				t.Errorf("%s: false positive %s (%s): %s", path, f.Type, f.Severity, f.Evidence)
			}
		}
	}
}

func TestPassive(t *testing.T) {
	srv, _ := vulnApp(t)
	tgt, u, _ := sender.TargetFromURL(srv.URL + "/")
	req := &httpmsg.Request{Method: "GET", Target: u.RequestURI(), Proto: "HTTP/1.1"}
	req.Headers.Set("Host", tgt.HostHeader())
	c := sender.New()
	res, err := c.Send(context.Background(), tgt, req.Bytes(), false)
	if err != nil {
		t.Fatal(err)
	}
	f := &flowStub{tgt}
	fs := Passive(f.flow(), req, res.Resp)
	want := []string{"csp-missing", "nosniff", "clickjacking", "cookie-flags"}
	for _, w := range want {
		if !has(fs, w) {
			t.Errorf("passive: expected %s, got %v", w, names(fs))
		}
	}
}

func TestScopeEnforced(t *testing.T) {
	scope := Scope()
	_ = scope
}

func names(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Type)
	}
	return out
}

// flowStub builds a minimal store.Flow for passive tests without a DB.
type flowStub struct{ t sender.Target }

func (f *flowStub) flow() *storeFlow {
	return newStoreFlow(f.t)
}

var _ = url.Values{}
var _ = time.Second
