package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

func TestBrowserBackground(t *testing.T) {
	for _, c := range []struct {
		host, path string
		headers    []string
		want       bool
	}{
		{"update.googleapis.com", "/service/update2/json", nil, true},
		{"optimizationguide-pa.googleapis.com", "/v1:GetModels", nil, true},
		{"r4---sn-abc.gvt1.com", "/edgedl/x", nil, true},
		{"accounts.google.com", "/ListAccounts", []string{"Origin", "https://www.google.com", "Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "no-cors"}, true},
		{"www.google.com", "/complete/search", []string{"Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "no-cors"}, true},
		{"www.google.com", "/async/newtab_ogb", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors"}, true},
		{"www.gstatic.com", "/og/_/js/x", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors"}, true},
		// The tester's own browsing, and what pages load.
		{"www.google.com", "/search", []string{"Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "navigate"}, false},
		{"accounts.google.com", "/signin", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Referer", "https://shop.example/"}, false},
		{"www.gstatic.com", "/recaptcha/api.js", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Referer", "https://shop.example/"}, false},
		{"fonts.googleapis.com", "/css", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors"}, false},
		{"shop.example", "/", []string{"Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "no-cors"}, false},
		{"notgvt1.com", "/", nil, false},
		{"www.google.com", "/", nil, false},
	} {
		r := &httpmsg.Request{Method: "GET", Target: c.path}
		for i := 0; i < len(c.headers); i += 2 {
			r.Headers.Set(c.headers[i], c.headers[i+1])
		}
		if got := browserBackground(sender.Target{Host: c.host, Port: 443, TLS: true}, r); got != c.want {
			t.Errorf("%s%s: got %v", c.host, c.path, got)
		}
	}
}

func TestBackgroundNotRecorded(t *testing.T) {
	p, st := newProxy(t)
	answered := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answered++; _, _ = w.Write([]byte("ok")) }))
	defer up.Close()
	// The upstream proxy stands in for the vendor's host.
	p.Client.Upstream = up.URL
	seen := 0
	p.OnFlow = func(*store.Flow, *httpmsg.Request, *httpmsg.Response) { seen++ }
	get := func() {
		t.Helper()
		pu, _ := url.Parse("http://" + p.Addr())
		c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
		res, err := c.Get("http://update.googleapis.com/service/update2")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
	}
	count := func() int64 { n, _, _ := st.Counts(); return n }

	// Interception must not hold it either: nobody would release it.
	if err := p.SetConfig(Config{Intercept: true}); err != nil {
		t.Fatal(err)
	}
	get()
	if count() != 0 || seen != 0 {
		t.Fatal("background traffic was recorded")
	}
	_ = p.SetConfig(Config{KeepBackground: true})
	get()
	if count() != 1 || seen != 1 {
		t.Fatal("it must be recorded when the tester asks for it")
	}
	_ = p.SetConfig(Config{})
	p.Scope = func() store.Scope { return store.Scope{{Host: "update.googleapis.com"}} }
	get()
	if count() != 2 {
		t.Fatal("a host in scope must always be recorded")
	}
	if answered == 0 {
		t.Fatal("the traffic must still get through")
	}
}
