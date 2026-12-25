package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/rajasentinal-dot/probelight/internal/certs"
	"github.com/rajasentinal-dot/probelight/internal/intruder"
	"github.com/rajasentinal-dot/probelight/internal/oast"
	"github.com/rajasentinal-dot/probelight/internal/proxy"
	"github.com/rajasentinal-dot/probelight/internal/scan"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/session"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

type console struct {
	t   *testing.T
	srv *httptest.Server
	st  *store.Store
}

func newConsole(t *testing.T) *console {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "p.plproj"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ca, err := certs.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	client, oastSrv := sender.New(), oast.New()
	t.Cleanup(oastSrv.Stop)
	var scope store.Scope
	s := New(&Server{Store: st, Proxy: proxy.New(ca, client, st), Client: client, Engine: scan.NewEngine(client, st, oastSrv), OAST: oastSrv,
		Scope: func() store.Scope { return scope }, SetScope: func(v store.Scope) error { scope = v; return nil },
		SignIn: func() session.Config { return session.Config{} }, SetSignIn: func(session.Config) error { return nil }, Token: "tok"})
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return &console{t, srv, st}
}

// call sends JSON when in is not nil and decodes the reply into a map.
func (c *console) call(path string, in any) (int, map[string]any) {
	c.t.Helper()
	method, body := "GET", io.Reader(nil)
	if in != nil {
		b, _ := json.Marshal(in)
		method, body = "POST", bytes.NewReader(b)
	}
	r, _ := http.NewRequest(method, c.srv.URL+path, body)
	r.Header.Set("X-Probelight-Token", "tok")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	b, _ := io.ReadAll(res.Body)
	line, _, _ := bytes.Cut(b, []byte("\n"))
	_ = json.Unmarshal(line, &out)
	return res.StatusCode, out
}

func gzipSite(t *testing.T) (*httptest.Server, map[string]any) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		fmt.Fprint(z, "<p>Welcome Back "+r.FormValue("q")+"</p>")
		z.Close()
	}))
	t.Cleanup(s.Close)
	u, _ := url.Parse(s.URL)
	port, _ := strconv.Atoi(u.Port())
	return s, map[string]any{"host": u.Hostname(), "port": port, "tls": false}
}

func TestRepeaterDecodesSavesAndIsSearchable(t *testing.T) {
	c := newConsole(t)
	_, target := gzipSite(t)
	_, r := c.call("/api/repeater", map[string]any{"target": target, "raw": "GET /a?q=x HTTP/1.1\r\nHost: h\r\n\r\n", "fixLength": true})
	if !strings.Contains(r["resp"].(string), "<p>Welcome Back x</p>") || r["decoded"] != "gzip" {
		t.Fatalf("response was not decoded: %v", r)
	}
	for q, want := range map[string]int{"welcome%20back": 1, "WELCOME": 1, "absent": 0} { // inside a compressed body, any case
		if _, h := c.call("/api/history?source=repeater&q="+q, nil); len(h["flows"].([]any)) != want {
			t.Errorf("search %q found %d, want %d", q, len(h["flows"].([]any)), want)
		}
	}
	for q, want := range map[string]int{"status=2": 1, "status=4,5": 0, "type=html": 1, "type=css,image": 0, "scope=1": 0, "noted=1": 0, "prefix=/a": 1, "prefix=/b": 0} {
		if _, h := c.call("/api/history?"+q, nil); len(h["flows"].([]any)) != want {
			t.Errorf("filter %s found %d, want %d", q, len(h["flows"].([]any)), want)
		}
	}
}

func TestIntruderNeedsScopeAndKeepsMessages(t *testing.T) {
	c := newConsole(t)
	_, target := gzipSite(t)
	// é is C3 A9 and ç is C3 A7: the second byte of ç is § in Latin-1.
	m := intruder.SafeMarker
	attack := map[string]any{"target": target, "template": "GET /?c=\u00c3\u00a7&q=" + m + "1" + m + " HTTP/1.1\r\nHost: h\r\n\r\n", "mode": "sniper",
		"sets": []any{map[string]any{"kind": "list", "list": []string{"aa", "bb"}}}, "concurrency": 1}
	if code, r := c.call("/api/intruder", attack); code != 403 || r["code"] != "scope" {
		t.Fatalf("attack outside scope: %d %v", code, r)
	}
	c.call("/api/scope", map[string]any{"scope": []any{map[string]any{"host": target["host"]}}})
	code, r := c.call("/api/intruder", attack)
	if code != 200 || r["total"] != 2.0 {
		t.Fatalf("attack in scope: %d %v", code, r)
	}
	_, d := c.call(fmt.Sprintf("/api/intruder/result?attack=%v&n=2", r["attack"]), nil)
	if !strings.Contains(fmt.Sprint(d["resp"]), "Welcome Back bb") || !strings.Contains(fmt.Sprint(d["req"]), "c=\u00c3\u00a7&q=bb") {
		t.Fatalf("messages were not kept: %v", d)
	}
}

func TestAttackMemoryIsBounded(t *testing.T) {
	var a attacks
	id := a.start()
	for i := 1; i <= 300; i++ {
		a.keep(id, &intruder.Result{N: i, Resp: make([]byte, 1<<20)})
	}
	if a.bytes > attackBytes || a.kept[attackKey{id, 1}] != nil || a.kept[attackKey{id, 300}] == nil {
		t.Fatalf("kept %d bytes in %d results", a.bytes, len(a.kept))
	}
}

func TestSettingsAreSavedInTheProject(t *testing.T) {
	c := newConsole(t)
	c.call("/api/proxy/config", map[string]any{"intercept": true, "rules": []any{map[string]any{"enabled": true, "part": "request-head", "match": "a", "replace": "b"}}, "passthrough": []string{"x.example"}})
	var p proxy.Config
	if err := c.st.Load("proxyConfig", &p); err != nil || len(p.Rules) != 1 || len(p.Passthrough) != 1 {
		t.Fatalf("proxy settings: %+v %v", p, err)
	}
	if p.Intercept {
		t.Error("interception must not come back on by itself")
	}
	if code, r := c.call("/api/oast", map[string]any{"enabled": true, "http": "127.0.0.1:0", "public": "127.0.0.1:1"}); code != 200 {
		t.Fatal(r)
	}
	var o oast.Config
	if _ = c.st.Load("oast", &o); !o.Enabled || o.Public != "127.0.0.1:1" {
		t.Fatalf("out-of-band settings: %+v", o)
	}
	c.call("/api/ui?key=repeater", map[string]any{"tabs": []int{1}})
	if _, r := c.call("/api/ui?key=repeater", nil); fmt.Sprint(r["value"]) != "map[tabs:[1]]" {
		t.Fatalf("console state: %v", r)
	}
}

func TestReportLeavesOutFalsePositives(t *testing.T) {
	c := newConsole(t)
	for _, n := range []string{"Real flaw", "Not a flaw"} {
		if _, err := c.st.AddIssue(&store.Issue{Type: n, Name: n, Severity: "high", Confidence: "firm"}); err != nil {
			t.Fatal(err)
		}
	}
	c.call("/api/issue/2/status", map[string]any{"status": "false_positive"})
	res, err := http.Get(c.srv.URL + "/api/report?format=html&token=tok")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(b), "Real flaw") || strings.Contains(string(b), "Not a flaw") {
		t.Fatal("the report must hold open findings only")
	}
}

func TestConsoleFiles(t *testing.T) {
	c := newConsole(t)
	for path, want := range map[string]string{"/": "text/html", "/js/main.js": "text/javascript", "/app.css": "text/css", "/icon.svg": "image/svg+xml"} {
		res, err := http.Get(c.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), want) || res.Header.Get("Content-Security-Policy") == "" {
			t.Errorf("%s: %d %s", path, res.StatusCode, res.Header.Get("Content-Type"))
		}
	}
	for path, want := range map[string]int{"/missing.js": 404, "/api/status": 401} {
		res, _ := http.Get(c.srv.URL + path)
		if res.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, res.StatusCode, want)
		}
	}
}
