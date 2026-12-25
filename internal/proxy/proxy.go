// Package proxy is the intercepting HTTP, HTTPS and WebSocket proxy.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/certs"
	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

// CertHost serves the CA certificate to a browser that uses the proxy.
const CertHost = "probelight.local"

// Rule rewrites messages automatically.
type Rule struct {
	Enabled bool   `json:"enabled"`
	Part    string `json:"part"` // request-head, request-body, response-head, response-body
	Match   string `json:"match"`
	Replace string `json:"replace"`
	Regex   bool   `json:"regex"`
	Comment string `json:"comment"`
	re      *regexp.Regexp
}

type Config struct {
	Intercept         bool     `json:"intercept"`
	InterceptResponse bool     `json:"interceptResponse"`
	ScopeOnly         bool     `json:"scopeOnly"` // intercept in-scope messages only
	Rules             []Rule   `json:"rules"`
	Passthrough       []string `json:"passthrough"`    // hosts tunnelled without decryption
	KeepBackground    bool     `json:"keepBackground"` // record what the browser sends for itself
}

// Held is a message waiting for the tester.
type Held struct {
	ID     int64         `json:"id"`
	Kind   string        `json:"kind"` // request or response
	Target sender.Target `json:"target"`
	Raw    string        `json:"raw"` // latin-1 text: one character per byte
	URL    string        `json:"url"`
	done   chan verdict
}

type verdict struct {
	drop bool
	raw  []byte // nil forwards unchanged
}

type Proxy struct {
	CA      *certs.Authority
	Client  *sender.Client
	Store   *store.Store
	Scope   func() store.Scope
	OnFlow  func(*store.Flow, *httpmsg.Request, *httpmsg.Response)
	OnEvent func(kind string, v any)

	mu     sync.Mutex
	cfg    Config
	held   map[int64]*Held
	nextID atomic.Int64
	ln     net.Listener
}

func New(ca *certs.Authority, c *sender.Client, s *store.Store) *Proxy {
	return &Proxy{CA: ca, Client: c, Store: s, held: map[int64]*Held{},
		Scope: func() store.Scope { return nil }, OnFlow: func(*store.Flow, *httpmsg.Request, *httpmsg.Response) {}, OnEvent: func(string, any) {}}
}

func (p *Proxy) Config() Config { p.mu.Lock(); defer p.mu.Unlock(); return p.cfg }

func (p *Proxy) SetConfig(c Config) error {
	for i := range c.Rules {
		r := &c.Rules[i]
		switch r.Part {
		case "request-head", "request-body", "response-head", "response-body":
		default:
			return fmt.Errorf("rule %d: unknown part %q", i+1, r.Part)
		}
		if r.Match == "" {
			return fmt.Errorf("rule %d: match is empty", i+1)
		}
		if r.Regex {
			var err error
			if r.re, err = regexp.Compile(r.Match); err != nil {
				return fmt.Errorf("rule %d: %w", i+1, err)
			}
		}
	}
	p.mu.Lock()
	p.cfg = c
	p.mu.Unlock()
	if !c.Intercept {
		p.release("request")
	}
	if !c.InterceptResponse {
		p.release("response")
	}
	return nil
}

func (p *Proxy) release(kind string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, h := range p.held {
		if h.Kind == kind {
			select {
			case h.done <- verdict{}:
			default:
			}
		}
	}
}

func (p *Proxy) Held() []*Held {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []*Held{}
	for _, h := range p.held {
		out = append(out, h)
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j].ID < out[i].ID {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// Resolve forwards or drops a held message. raw may be nil for "unchanged".
func (p *Proxy) Resolve(id int64, drop bool, raw []byte) error {
	p.mu.Lock()
	h := p.held[id]
	p.mu.Unlock()
	if h == nil {
		return errors.New("that message is no longer waiting")
	}
	if raw != nil && !drop {
		var err error
		if h.Kind == "request" {
			_, err = httpmsg.ParseRequest(raw)
		} else {
			_, err = httpmsg.ParseResponse(raw)
		}
		if err != nil {
			return err
		}
	}
	select {
	case h.done <- verdict{drop, raw}:
		return nil
	default:
		return errors.New("that message was already handled")
	}
}

func (p *Proxy) hold(ctx context.Context, kind string, t sender.Target, url string, raw []byte) verdict {
	h := &Held{ID: p.nextID.Add(1), Kind: kind, Target: t, URL: url, Raw: Latin1(raw), done: make(chan verdict, 1)}
	p.mu.Lock()
	p.held[h.ID] = h
	p.mu.Unlock()
	p.OnEvent("held", h.ID)
	defer func() {
		p.mu.Lock()
		delete(p.held, h.ID)
		p.mu.Unlock()
		p.OnEvent("released", h.ID)
	}()
	select {
	case v := <-h.done:
		return v
	case <-ctx.Done():
		return verdict{drop: true}
	}
}

// Latin1 maps each byte to one character, so binary bodies survive a round
// trip through the browser UI. FromLatin1 is the inverse.
func Latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// FromLatin1 encodes characters above U+00FF as UTF-8.
func FromLatin1(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		if r < 256 {
			out = append(out, byte(r))
		} else {
			out = append(out, string(r)...)
		}
	}
	return out
}

func (p *Proxy) Listen(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	p.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
			go p.serve(c)
		}
	}()
	return nil
}

func (p *Proxy) Addr() string { return p.ln.Addr().String() }
func (p *Proxy) Close() error { return p.ln.Close() }

type peeked struct {
	net.Conn
	br *bufio.Reader
}

func (c peeked) Read(b []byte) (int, error) { return c.br.Read(b) }

func (p *Proxy) serve(c net.Conn) {
	defer c.Close()
	defer func() {
		if e := recover(); e != nil {
			slog.Error("proxy connection failed", "panic", e)
		}
	}()
	br := bufio.NewReaderSize(c, 16<<10)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Minute))
	req, err := httpmsg.ReadRequestHead(br)
	if err != nil {
		return
	}
	if req.Method != "CONNECT" {
		p.loop(c, br, nil, req)
		return
	}
	host, ps, err := net.SplitHostPort(req.Target)
	port, perr := strconv.Atoi(ps)
	if err != nil || perr != nil {
		writeError(c, 400, "Bad CONNECT target")
		return
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	t := sender.Target{Host: host, Port: port}
	for _, h := range p.Config().Passthrough {
		if (store.Scope{{Host: h}}).Contains(t, "") {
			p.tunnel(peeked{c, br}, t)
			return
		}
	}
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] != 0x16 { // plain HTTP inside the tunnel, for example ws://
		p.loop(c, br, &t, nil)
		return
	}
	t.TLS = true
	tc := tls.Server(peeked{c, br}, &tls.Config{
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.ServerName != "" {
				return p.CA.Leaf(h.ServerName)
			}
			return p.CA.Leaf(host)
		},
	})
	if err := tc.Handshake(); err != nil {
		p.OnEvent("tls-error", host+": "+err.Error())
		return
	}
	defer tc.Close()
	p.loop(tc, bufio.NewReaderSize(tc, 16<<10), &t, nil)
}

func (p *Proxy) tunnel(c net.Conn, t sender.Target) {
	up, err := p.Client.Dial(context.Background(), t)
	if err != nil {
		return
	}
	defer up.Close()
	_ = c.SetDeadline(time.Time{})
	pipe(c, up)
}

func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
}

// loop serves requests on one client connection. fixed is the CONNECT target,
// or nil when the client sends absolute-form requests.
func (p *Proxy) loop(c net.Conn, br *bufio.Reader, fixed *sender.Target, req *httpmsg.Request) {
	for {
		if req == nil {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Minute))
			var err error
			if req, err = httpmsg.ReadRequestHead(br); err != nil {
				return
			}
		}
		if strings.EqualFold(req.Headers.Get("Expect"), "100-continue") {
			_, _ = io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n")
			req.Headers.Del("Expect")
		}
		if err := httpmsg.ReadRequestBody(br, req, httpmsg.MaxDecodedBody); err != nil {
			writeError(c, 413, err.Error())
			return
		}
		_ = c.SetReadDeadline(time.Time{})
		t := sender.Target{}
		if fixed != nil {
			t = *fixed
		} else {
			var ok bool
			if t, ok = absolute(req); !ok {
				p.serveLocal(c, req)
				return
			}
		}
		if t.Host == CertHost {
			p.serveLocal(c, req)
			return
		}
		if !p.exchange(c, br, t, req) {
			return
		}
		req = nil
	}
}

// absolute rewrites an absolute-form target to origin form.
func absolute(r *httpmsg.Request) (sender.Target, bool) {
	t, _, err := sender.TargetFromURL(r.Target)
	if err != nil {
		return t, false
	}
	rest := r.Target[strings.Index(r.Target, "://")+3:]
	if i := strings.IndexAny(rest, "/?"); i < 0 {
		r.Target = "/"
	} else if rest = rest[i:]; rest[0] == '?' {
		r.Target = "/" + rest
	} else {
		r.Target = rest
	}
	return t, true
}

func (p *Proxy) serveLocal(c net.Conn, r *httpmsg.Request) {
	body, ct, extra := []byte(`<!doctype html><title>Probelight</title><h1>Probelight proxy</h1><p><a href="/ca.crt">Download the CA certificate</a>, then trust it for websites in the browser that you test with. Remove it when you finish.</p>`), "text/html", ""
	if r.Path() == "/ca.crt" {
		body, ct, extra = p.CA.DER(), "application/x-x509-ca-cert", "Content-Disposition: attachment; filename=probelight-ca.crt\r\n"
	}
	fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\n%sContent-Length: %d\r\nConnection: close\r\n\r\n", ct, extra, len(body))
	_, _ = c.Write(body)
}

func writeError(w io.Writer, code int, msg string) {
	b := "<!doctype html><title>Probelight</title><h1>Probelight could not complete this request</h1><p>" + html.EscapeString(msg) + "</p>"
	fmt.Fprintf(w, "HTTP/1.1 %d Proxy error\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", code, len(b), b)
}

func (r *Rule) apply(b []byte) []byte {
	if r.re != nil {
		return r.re.ReplaceAll(b, []byte(r.Replace))
	}
	return bytes.ReplaceAll(b, []byte(r.Match), []byte(r.Replace))
}

func active(cfg Config, part string) (out []*Rule) {
	for i := range cfg.Rules {
		if cfg.Rules[i].Enabled && cfg.Rules[i].Part == part {
			out = append(out, &cfg.Rules[i])
		}
	}
	return
}

func rewriteRequest(cfg Config, r *httpmsg.Request) (*httpmsg.Request, bool) {
	hr, bodyRules := active(cfg, "request-head"), active(cfg, "request-body")
	if len(hr)+len(bodyRules) == 0 {
		return r, false
	}
	before := r.Bytes()
	head, body := bytes.TrimSuffix(r.Head(), []byte("\r\n\r\n")), r.Body
	for _, x := range hr {
		head = x.apply(head)
	}
	for _, x := range bodyRules {
		body = x.apply(body)
	}
	n, err := httpmsg.ParseRequest(append(append(head, "\r\n\r\n"...), body...))
	if err != nil {
		return r, false
	}
	if len(n.Body) != len(r.Body) {
		n.FixLength()
	}
	return n, !bytes.Equal(before, n.Bytes())
}

// exchange handles one request and reports whether the connection can be kept.
func (p *Proxy) exchange(c net.Conn, br *bufio.Reader, t sender.Target, req *httpmsg.Request) bool {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := p.Config()
	req.Headers.Del("Proxy-Connection")
	req.Headers.Del("Proxy-Authorization")
	keep := !strings.EqualFold(req.Headers.Get("Connection"), "close") && req.Proto != "HTTP/1.0"
	inScope := p.Scope().Contains(t, req.Path())
	background := !cfg.KeepBackground && !inScope && browserBackground(t, req)
	if background {
		cfg = Config{} // pass it on as it is: no interception and no rules
	}
	req, edited := rewriteRequest(cfg, req)
	inScope = inScope || p.Scope().Contains(t, req.Path())
	holdable := !cfg.ScopeOnly || inScope
	url := t.Origin() + req.Target
	if cfg.Intercept && holdable {
		v := p.hold(ctx, "request", t, url, req.Bytes())
		if v.drop {
			writeError(c, 502, "The request was dropped in Intercept.")
			return false
		}
		if v.raw != nil && !bytes.Equal(v.raw, req.Bytes()) {
			if n, err := httpmsg.ParseRequest(v.raw); err == nil {
				if len(n.Body) != len(req.Body) {
					n.FixLength()
				}
				req, edited = n, true
			}
		}
	}
	flow := store.NewFlow("proxy", t, req)
	flow.Edited, flow.Background = edited, background
	fail := func(err error) bool {
		flow.Error = err.Error()
		p.save(flow, req, nil)
		writeError(c, 502, err.Error())
		return false
	}
	up, err := p.Client.Dial(ctx, t)
	if err != nil {
		return fail(err)
	}
	defer up.Close()
	start := time.Now()
	if _, err := up.Write(req.Bytes()); err != nil {
		return fail(err)
	}
	_ = up.SetReadDeadline(time.Now().Add(2 * time.Minute))
	resp, err := httpmsg.ReadResponseHead(up.BR)
	if err != nil {
		return fail(err)
	}
	_ = up.SetReadDeadline(time.Time{})
	if resp.Status == 101 {
		flow.SetResponse(resp, time.Since(start))
		p.save(flow, req, resp)
		if _, err := c.Write(resp.Head()); err != nil {
			return false
		}
		p.websocket(flow, peeked{c, br}, peeked{up.Conn, up.BR}, resp)
		return false
	}
	rd, _, err := httpmsg.ResponseBody(up.BR, resp, req.Method)
	if err != nil {
		return fail(err)
	}
	headRules, bodyRules := active(cfg, "response-head"), active(cfg, "response-body")
	hold := cfg.InterceptResponse && holdable
	if hold || len(headRules)+len(bodyRules) > 0 {
		return p.buffered(ctx, c, flow, req, resp, rd, start, headRules, bodyRules, hold, url) && keep
	}
	return p.stream(c, flow, req, resp, rd, start, keep)
}

func (p *Proxy) save(f *store.Flow, rq *httpmsg.Request, rs *httpmsg.Response) {
	if f.Background {
		return
	}
	if err := p.Store.AddFlow(f); err != nil {
		slog.Error("could not save a request to the project", "err", err)
		return
	}
	p.OnFlow(f, rq, rs)
}

// stream copies the body to the client as it arrives and keeps a bounded copy.
func (p *Proxy) stream(c net.Conn, flow *store.Flow, req *httpmsg.Request, resp *httpmsg.Response, rd io.Reader, start time.Time, keep bool) bool {
	out := *resp
	out.Headers = append(httpmsg.Headers(nil), resp.Headers...)
	framed := out.Headers.Has("Content-Length") && !out.Headers.Has("Transfer-Encoding")
	useChunks := rd != nil && !framed && req.Proto == "HTTP/1.1"
	if rd != nil && !framed {
		out.Headers.Del("Transfer-Encoding")
		if useChunks {
			out.Headers.Add("Transfer-Encoding", "chunked")
		} else {
			keep = false
		}
	}
	if keep {
		out.Headers.Del("Connection")
	} else {
		out.Headers.Set("Connection", "close")
	}
	_, werr := c.Write(out.Head())
	var err error
	if rd != nil {
		buf := make([]byte, 32<<10)
		for werr == nil {
			var n int
			n, err = rd.Read(buf)
			if n > 0 {
				if room := httpmsg.MaxCapture - len(resp.Body); room > 0 {
					resp.Body = append(resp.Body, buf[:min(n, room)]...)
				}
				if useChunks {
					_, werr = fmt.Fprintf(c, "%x\r\n%s\r\n", n, buf[:n])
				} else {
					_, werr = c.Write(buf[:n])
				}
				flow.Length += int64(n)
			}
			if err != nil {
				break
			}
		}
		if err == io.EOF {
			err = nil
			if useChunks && werr == nil {
				_, werr = io.WriteString(c, "0\r\n\r\n")
			}
		}
	}
	total := flow.Length
	flow.SetResponse(resp, time.Since(start))
	flow.Length = total
	if err != nil {
		flow.Error = "response body: " + err.Error()
	}
	p.save(flow, req, resp)
	return keep && err == nil && werr == nil
}

func (p *Proxy) buffered(ctx context.Context, c net.Conn, flow *store.Flow, req *httpmsg.Request, resp *httpmsg.Response, rd io.Reader, start time.Time, hr, bodyRules []*Rule, hold bool, url string) bool {
	if rd != nil {
		b, err := io.ReadAll(io.LimitReader(rd, httpmsg.MaxDecodedBody+1))
		if err == nil && len(b) > httpmsg.MaxDecodedBody {
			err = errors.New("the response is too large to edit; turn off response interception and response rules for it")
		}
		if err != nil {
			flow.Error = err.Error()
			p.save(flow, req, nil)
			writeError(c, 502, err.Error())
			return false
		}
		resp.Body = b
	}
	dur := time.Since(start)
	noBody := rd == nil
	orig := resp
	if !noBody {
		resp = &httpmsg.Response{Proto: orig.Proto, Status: orig.Status, Reason: orig.Reason, Headers: append(httpmsg.Headers(nil), orig.Headers...), Body: orig.Decoded()}
		resp.Headers.Del("Content-Encoding")
		resp.Headers.Del("Transfer-Encoding")
		resp.Headers.Set("Content-Length", strconv.Itoa(len(resp.Body)))
	}
	head, body := bytes.TrimSuffix(resp.Head(), []byte("\r\n\r\n")), resp.Body
	for _, r := range hr {
		head = r.apply(head)
	}
	for _, r := range bodyRules {
		body = r.apply(body)
	}
	raw := append(append(append([]byte(nil), head...), "\r\n\r\n"...), body...)
	if hold {
		v := p.hold(ctx, "response", flow.Target, url, raw)
		if v.drop {
			writeError(c, 502, "The response was dropped in Intercept.")
			flow.SetResponse(orig, dur)
			p.save(flow, req, orig)
			return false
		}
		if v.raw != nil {
			raw = v.raw
		}
	}
	if n, err := httpmsg.ParseResponse(raw); err == nil {
		flow.Edited = flow.Edited || !bytes.Equal(raw, resp.Bytes())
		resp = n
	}
	if !noBody {
		resp.Headers.Set("Content-Length", strconv.Itoa(len(resp.Body)))
	}
	resp.Headers.Del("Connection")
	flow.SetResponse(resp, dur)
	p.save(flow, req, resp)
	_, err := c.Write(resp.Bytes())
	return err == nil
}

// websocket relays frames unchanged and records complete messages.
func (p *Proxy) websocket(flow *store.Flow, client, server net.Conn, resp *httpmsg.Response) {
	deflate := strings.Contains(strings.ToLower(resp.Headers.Get("Sec-WebSocket-Extensions")), "permessage-deflate")
	noTakeover := map[string]bool{
		"out": strings.Contains(resp.Headers.Get("Sec-WebSocket-Extensions"), "client_no_context_takeover"),
		"in":  strings.Contains(resp.Headers.Get("Sec-WebSocket-Extensions"), "server_no_context_takeover"),
	}
	done := make(chan struct{}, 2)
	relay := func(dir string, src, dst net.Conn) {
		defer func() { done <- struct{}{} }()
		w := &frameLog{emit: func(op int, data []byte) {
			m := &store.WSMessage{Flow: flow.ID, TS: time.Now().UnixMilli(), Dir: dir, Op: op, Data: data, URL: flow.Host + flow.Path}
			if err := p.Store.AddWS(m); err == nil {
				p.OnEvent("ws", m.ID)
			}
		}}
		if deflate {
			w.inflate = &inflater{reset: noTakeover[dir]}
		}
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
				w.feed(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}
	go relay("out", client, server)
	go relay("in", server, client)
	<-done
	client.Close()
	server.Close()
	<-done
}
