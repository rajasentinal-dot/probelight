package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"strconv"
	"sync"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/intruder"
	"github.com/rajasentinal-dot/probelight/internal/proxy"
)

// Info describes the running program to the console.
type Info struct {
	Version string `json:"version"`
	Project string `json:"project"`
	Proxy   string `json:"proxy"`
	Browser string `json:"browser"` // name of the browser OpenBrowser starts, or ""
}

func (s *Server) status(_ http.ResponseWriter, _ *http.Request) (any, error) {
	flows, ws, err := s.Store.Counts()
	if err != nil {
		return nil, err
	}
	c := s.Proxy.Config()
	return map[string]any{"info": s.Info, "os": runtime.GOOS, "flows": flows, "ws": ws, "scanned": s.Engine.Scanned(),
		"intercept": c.Intercept || c.InterceptResponse, "caExpires": s.Proxy.CA.NotAfter().UnixMilli()}, nil
}

// uiState keeps the console's own state, such as open Repeater tabs, in the
// project file. The server does not interpret it.
func (s *Server) uiState(_ http.ResponseWriter, r *http.Request) (any, error) {
	key := r.URL.Query().Get("key")
	if key == "" || len(key) > 64 {
		return nil, errors.New("missing key")
	}
	if r.Method == "POST" {
		v, err := body[json.RawMessage](r)
		if err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, s.Store.Put("ui:"+key, v)
	}
	v := json.RawMessage("null")
	err := s.Store.Load("ui:"+key, &v)
	return map[string]any{"value": v}, err
}

func (s *Server) browser(_ http.ResponseWriter, r *http.Request) (any, error) {
	if r.Method != "POST" {
		return nil, errCode(405, "use POST")
	}
	if s.OpenBrowser == nil {
		return nil, errors.New("no Chrome, Edge or Chromium was found: set your own browser's proxy to " + s.Info.Proxy)
	}
	in, err := body[struct {
		URL string `json:"url"`
	}](r)
	if err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, s.OpenBrowser(in.URL)
}

func (s *Server) ca(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", "attachment; filename=probelight-ca.crt")
	_, _ = w.Write(s.Proxy.CA.DER())
}

// viewResponse is a stored response as text for the console, with its content
// encoding undone. decoded names that encoding, or is "" when there was none.
func viewResponse(raw []byte) (text, decoded string) {
	r, err := httpmsg.ParseResponse(raw)
	if err != nil || len(r.Body) == 0 {
		return proxy.Latin1(raw), ""
	}
	enc := r.Headers.Get("Content-Encoding")
	if enc == "" {
		return proxy.Latin1(raw), ""
	}
	d := r.Decoded()
	if string(d) == string(r.Body) {
		return proxy.Latin1(raw), ""
	}
	return proxy.Latin1(append(r.Head(), d...)), enc
}

// attacks keeps the messages behind recent Intruder results in memory, up to a
// fixed number of bytes, so that a row can be opened after the attack.
type attacks struct {
	mu    sync.Mutex
	next  int64
	bytes int
	order []attackKey // oldest first
	kept  map[attackKey]*intruder.Result
}

type attackKey struct {
	attack int64
	n      int
}

const (
	attackBytes = 192 << 20
	attackEach  = 2 << 20
)

func (a *attacks) start() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.next++
	return a.next
}

func (a *attacks) keep(id int64, r *intruder.Result) {
	size := len(r.Req) + len(r.Resp)
	if size > attackEach {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.kept == nil {
		a.kept = map[attackKey]*intruder.Result{}
	}
	k := attackKey{id, r.N}
	a.kept[k], a.bytes, a.order = r, a.bytes+size, append(a.order, k)
	for a.bytes > attackBytes {
		old := a.kept[a.order[0]]
		a.bytes -= len(old.Req) + len(old.Resp)
		delete(a.kept, a.order[0])
		a.order = a.order[1:]
	}
}

func (s *Server) intruderResult(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, _ := strconv.ParseInt(r.URL.Query().Get("attack"), 10, 64)
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	s.attacks.mu.Lock()
	res := s.attacks.kept[attackKey{id, n}]
	s.attacks.mu.Unlock()
	if res == nil {
		return nil, errCode(404, "that message is no longer in memory")
	}
	resp, dec := viewResponse(res.Resp)
	return map[string]any{"req": proxy.Latin1(res.Req), "resp": resp, "decoded": dec, "error": res.Error}, nil
}
