package proxy

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/certs"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

func newProxy(t *testing.T) (*Proxy, *store.Store) {
	dir := t.TempDir()
	ca, err := certs.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir + "/p.plproj")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	p := New(ca, sender.New(), st)
	if err := p.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p, st
}

// clientThrough builds an HTTP client that proxies through p and trusts its CA.
func clientThrough(t *testing.T, p *Proxy) *http.Client {
	pu, _ := url.Parse("http://" + p.Addr())
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:           http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{RootCAs: caPool(t, p)},
	}}
}

func caPool(t *testing.T, p *Proxy) *x509CertPool {
	pool := newCertPool()
	if !pool.AppendCertsFromPEM(p.CA.PEM()) {
		t.Fatal("bad CA PEM")
	}
	return pool
}

func TestProxyHTTPSAndCapture(t *testing.T) {
	p, st := newProxy(t)
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		defer gz.Close()
		fmt.Fprintf(gz, "hello %s", r.URL.Query().Get("n"))
	}))
	defer backend.Close()

	resp, err := clientThrough(t, p).Get(backend.URL + "/?n=world")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "hello world" {
		t.Fatalf("client got %q", b)
	}
	time.Sleep(50 * time.Millisecond)
	flows, _ := st.Flows(store.Query{})
	if len(flows) != 1 || flows[0].Status != 200 || flows[0].Host == "" {
		t.Fatalf("flow not captured: %+v", flows)
	}
}

func TestProxyMatchReplace(t *testing.T) {
	p, _ := newProxy(t)
	var got string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Test")
		fmt.Fprint(w, "ok")
	}))
	defer backend.Close()
	p.SetConfig(Config{Rules: []Rule{{Enabled: true, Part: "request-head", Match: "X-Test: a", Replace: "X-Test: b"}}})
	req, _ := http.NewRequest("GET", backend.URL, nil)
	req.Header.Set("X-Test", "a")
	if _, err := clientThrough(t, p).Do(req); err != nil {
		t.Fatal(err)
	}
	if got != "b" {
		t.Fatalf("match/replace failed, backend saw %q", got)
	}
}

func TestProxyInterceptDrop(t *testing.T) {
	p, _ := newProxy(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }))
	defer backend.Close()
	p.SetConfig(Config{Intercept: true})
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if h := p.Held(); len(h) > 0 {
				p.Resolve(h[0].ID, true, nil)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	resp, err := clientThrough(t, p).Get(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 502 {
		t.Fatalf("dropped request did not return 502, got %d", resp.StatusCode)
	}
}

func TestLatin1RoundTrip(t *testing.T) {
	for _, b := range [][]byte{{0, 1, 2, 255, 128, 'a'}, []byte("normal text"), {}} {
		if got := FromLatin1(Latin1(b)); string(got) != string(b) {
			t.Fatalf("latin1 round trip: %v -> %v", b, got)
		}
	}
}

// Minimal cert-pool shims so the test file needs no extra imports at top.
type x509CertPool = certPool

var _ = context.Background
var _ = bufio.NewReader
var _ = net.Dial
var _ = strings.TrimSpace

func TestProxyPlainHTTPCapture(t *testing.T) {
	p, st := newProxy(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok %s", r.URL.Query().Get("q"))
	}))
	defer backend.Close()
	resp, err := clientThrough(t, p).Get(backend.URL + "/x?q=hi")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	time.Sleep(50 * time.Millisecond)
	flows, _ := st.Flows(store.Query{})
	if len(flows) != 1 {
		t.Fatalf("plain HTTP flow not captured: %d flows", len(flows))
	}
	if flows[0].Path != "/x" || flows[0].Query != "q=hi" || flows[0].Status != 200 {
		t.Fatalf("bad capture: %+v", flows[0])
	}
}

func TestProxyRawAbsoluteForm(t *testing.T) {
	p, st := newProxy(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "backend-ok")
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	conn, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Exactly what curl -x sends for an http target.
	req := "GET " + backend.URL + "/s?q=hi HTTP/1.1\r\nHost: " + bu.Host + "\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\nProxy-Connection: Keep-Alive\r\n\r\n"
	conn.Write([]byte(req))
	var got []byte
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for !strings.Contains(string(got), "backend-ok") {
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			break
		}
	}
	if !strings.Contains(string(got), "backend-ok") {
		t.Fatalf("no backend body: %q", got)
	}
	time.Sleep(80 * time.Millisecond)
	flows, _ := st.Flows(store.Query{})
	if len(flows) != 1 {
		t.Fatalf("raw absolute-form not captured: %d flows; response was %q", len(flows), got)
	}
}
