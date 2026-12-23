package session

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

func start(t *testing.T, srv *httptest.Server, cfg Config) error {
	t.Helper()
	tgt, _, _ := sender.TargetFromURL(srv.URL)
	s, err := New(sender.New(), cfg, store.Scope{{Host: tgt.Host, Port: tgt.Port}}, tgt, "/")
	if err != nil {
		return err
	}
	_, err = s.Start(context.Background())
	return err
}

func TestPasswordStaysOnAllowedHosts(t *testing.T) {
	var leaked atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Add(1) }))
	defer other.Close()
	for name, h := range map[string]http.HandlerFunc{
		"form action": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<form method=post action="%s"><input name=user><input type=password name=pass></form>`, other.URL)
		},
		"307 redirect": func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" {
				http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<form method=post><input name=user><input type=password name=pass></form>`)
		},
		"GET form": func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.RawQuery, "hunter2") {
				leaked.Add(1)
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<form><input name=user><input type=password name=pass></form>`)
		},
	} {
		srv := httptest.NewServer(h)
		if err := start(t, srv, Config{Enabled: true, Mode: ModeForm, LoginURL: srv.URL, Username: "u", Password: "hunter2"}); err == nil {
			t.Errorf("%s: sign-in should have been refused", name)
		}
		srv.Close()
	}
	if leaked.Load() != 0 {
		t.Errorf("credentials left the allowed host %d times", leaked.Load())
	}
}

func TestSuppliedSessionIsNotSentToAnotherSite(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	err := start(t, srv, Config{Enabled: true, Mode: ModeManual, LoginURL: "https://bank.example", Cookie: "sid=1"})
	if err == nil || hits.Load() != 0 {
		t.Errorf("err %v, %d requests", err, hits.Load())
	}
}

func TestPublicCheckPageIsRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/login" && r.Method == "GET" {
			fmt.Fprint(w, `<form method=post><input name=user><input type=password name=pass></form>`)
			return
		}
		fmt.Fprint(w, "same for everyone")
	}))
	defer srv.Close()
	err := start(t, srv, Config{Enabled: true, Mode: ModeForm, LoginURL: srv.URL + "/login", Username: "user", Password: "x"})
	if err == nil || !strings.Contains(err.Error(), "looks the same signed out") {
		t.Errorf("got %v", err)
	}
}

func TestSecretsAreNotSavedOrMoved(t *testing.T) {
	c := Config{Enabled: true, Mode: ModeForm, LoginURL: "https://a.example/login", Username: "u", Password: "hunter2", Cookie: "ck", Headers: "X-Key: hk"}
	b, _ := json.Marshal(c.Redacted())
	for _, s := range []string{"hunter2", "ck\"", "hk"} {
		if strings.Contains(string(b), s) {
			t.Errorf("%q in %s", s, b)
		}
	}
	if got := c.Redacted().WithSecretsFrom(c); got.Password != "hunter2" {
		t.Error("an unchanged login should keep its password")
	}
	moved := c.Redacted()
	moved.LoginURL = "https://evil.example/login"
	if got := moved.WithSecretsFrom(c); got.Password != "" {
		t.Error("the password followed a changed login address")
	}
}

func TestLoginFormReading(t *testing.T) {
	base, _ := url.Parse("https://a.example/x/login")
	fs := parseForms(base, []byte(`<form action="/search"><input name=q></form>
	<form id=reg method=post action=/register><input name=email><input type=password name=p1><input type=password name=p2></form>
	<form id=in method=post action="do?a=1&amp;b=2"><input type=hidden name=t value="a&quot;b"><input name=company value=acme>
	<input type=checkbox name=remember><input type=checkbox name=terms value=y checked><select name=lang><option value=en>E<option value=fr selected>F</select>
	<input type=submit name=cancel value=no disabled></form>
	<input form=in name=user_name><input form=in type=password name=secret><button form=in name=act value=go>Go</button>`))
	f := loginForm(fs, "")
	if f == nil || f.action != "https://a.example/x/do?a=1&b=2" {
		t.Fatalf("%+v", f)
	}
	v, ok := f.fill(Config{Username: "bob", Password: "pw"})
	if want := "act=go&company=acme&lang=fr&secret=pw&t=a%22b&terms=y&user_name=bob"; !ok || v.Encode() != want {
		t.Errorf("got  %s\nwant %s", v.Encode(), want)
	}
}

func TestAvoid(t *testing.T) {
	tgt := sender.Target{Host: "a.example", Port: 443, TLS: true}
	s, err := New(sender.New(), Config{Enabled: true, Mode: ModeManual, LoginURL: "https://a.example", Cookie: "a=b", Avoid: "/billing\n"}, nil, tgt, "/")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		method, target, body string
		avoid                bool
	}{
		{"GET", "/logout", "", true}, {"GET", "/user/sign-out?x=1", "", true}, {"GET", "/userLogout.do", "", true},
		{"GET", "/index.php?action=logout", "", true}, {"POST", "/user", "op=signout", true},
		{"POST", "/account/delete", "a=1", true}, {"POST", "/profile", "new_password=x", true}, {"GET", "/billing/pay", "", true},
		{"GET", "/catalogoutlet", "", false}, {"GET", "/blog/outdoor", "", false}, {"GET", "/go?next=/logout", "", false},
		{"GET", "/account", "", false}, {"POST", "/note", "text=please sign out", false}, {"GET", "/password-policy", "", false},
	} {
		r := &httpmsg.Request{Method: c.method, Target: c.target, Proto: "HTTP/1.1", Body: []byte(c.body)}
		r.Headers.Set("Content-Type", "application/x-www-form-urlencoded")
		if why := s.Avoid(tgt, r); (why != "") != c.avoid {
			t.Errorf("%s %s %s: %q", c.method, c.target, c.body, why)
		}
	}
}
