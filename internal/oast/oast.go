// Package oast is a small out-of-band interaction server. It records HTTP and
// DNS requests that carry a token which a scan placed in a payload.
package oast

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type Config struct {
	Enabled bool   `json:"enabled"`
	HTTP    string `json:"http"`   // listen address, for example 0.0.0.0:8088
	DNS     string `json:"dns"`    // optional listen address, for example 0.0.0.0:53
	Public  string `json:"public"` // host[:port] that targets use to reach the HTTP listener
	Domain  string `json:"domain"` // optional domain delegated to the DNS listener
}

type Hit struct {
	TS    int64  `json:"ts"`
	Kind  string `json:"kind"`
	Token string `json:"token"`
	From  string `json:"from"`
	Raw   string `json:"raw"`
	Label string `json:"label"`
}

type Server struct {
	OnHit func(Hit)

	mu     sync.Mutex
	cfg    Config
	tokens map[string]string // token to label
	waits  map[string]chan struct{}
	hits   []Hit
	http   *http.Server
	dns    net.PacketConn
}

func New() *Server {
	return &Server{OnHit: func(Hit) {}, tokens: map[string]string{}, waits: map[string]chan struct{}{}}
}

var reToken = regexp.MustCompile(`pl[0-9a-f]{20}`)

func (s *Server) Config() Config { s.mu.Lock(); defer s.mu.Unlock(); return s.cfg }

func (s *Server) Start(c Config) error {
	s.Stop()
	if !c.Enabled {
		s.mu.Lock()
		s.cfg = c
		s.mu.Unlock()
		return nil
	}
	if c.Public == "" {
		return errors.New("set the public address that targets can reach")
	}
	ln, err := net.Listen("tcp", c.HTTP)
	if err != nil {
		return err
	}
	var pc net.PacketConn
	if c.DNS != "" {
		if pc, err = net.ListenPacket("udp", c.DNS); err != nil {
			ln.Close()
			return err
		}
	}
	srv := &http.Server{Handler: http.HandlerFunc(s.handle), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 20 * time.Second, MaxHeaderBytes: 64 << 10}
	s.mu.Lock()
	s.cfg, s.http, s.dns = c, srv, pc
	s.mu.Unlock()
	go srv.Serve(ln)
	if pc != nil {
		go s.serveDNS(pc, net.ParseIP(hostOnly(c.Public)))
	}
	return nil
}

func hostOnly(a string) string {
	if h, _, err := net.SplitHostPort(a); err == nil {
		return h
	}
	return a
}

func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.http != nil {
		s.http.Close()
		s.http = nil
	}
	if s.dns != nil {
		s.dns.Close()
		s.dns = nil
	}
	s.cfg.Enabled = false
}

// NewURL returns a unique URL and its token, or "" when the server is off.
func (s *Server) NewURL(label string) (url, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.cfg.Enabled {
		return "", ""
	}
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	token = "pl" + hex.EncodeToString(b)
	s.tokens[token] = label
	s.waits[token] = make(chan struct{})
	if s.cfg.Domain != "" {
		return "http://" + token + "." + s.cfg.Domain + "/" + token, token
	}
	return "http://" + s.cfg.Public + "/" + token, token
}

// Wait returns the first hit for a token, or nil after d.
func (s *Server) Wait(token string, d time.Duration) *Hit {
	s.mu.Lock()
	ch := s.waits[token]
	s.mu.Unlock()
	if ch == nil {
		return nil
	}
	select {
	case <-ch:
	case <-time.After(d):
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.hits {
		if h.Token == token {
			return &h
		}
	}
	return nil
}

func (s *Server) Hits() []Hit {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Hit{}, s.hits...)
}

func (s *Server) record(kind, token, from, raw string) {
	s.mu.Lock()
	label, ok := s.tokens[token]
	if !ok || len(s.hits) >= 5000 { // ignore noise from internet scanners
		s.mu.Unlock()
		return
	}
	h := Hit{time.Now().UnixMilli(), kind, token, from, raw, label}
	s.hits = append(s.hits, h)
	if ch := s.waits[token]; ch != nil {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}
	s.mu.Unlock()
	s.OnHit(h)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	raw, err := httputil.DumpRequest(r, true)
	if err != nil {
		raw, _ = httputil.DumpRequest(r, false)
	}
	if t := reToken.FindString(strings.ToLower(r.Host + " " + r.URL.String())); t != "" {
		s.record("http", t, r.RemoteAddr, string(raw))
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, Proof(t))
		return
	}
	http.NotFound(w, r)
}

// Proof is what the HTTP listener answers. Seeing it in a target's response
// shows that the target returned the fetched content. It differs from the
// token so that plain reflection of the payload does not match.
func Proof(token string) string {
	b, _ := hex.DecodeString(strings.TrimPrefix(token, "pl"))
	for i := range b {
		b[i] ^= 0x5a
	}
	return "oast-" + hex.EncodeToString(b)
}

func (s *Server) serveDNS(pc net.PacketConn, ip net.IP) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		var m dnsmessage.Message
		if m.Unpack(buf[:n]) != nil || m.Response || len(m.Questions) != 1 {
			continue
		}
		q := m.Questions[0]
		if t := reToken.FindString(strings.ToLower(q.Name.String())); t != "" {
			s.record("dns", t, from.String(), fmt.Sprintf("%s %s", q.Type, q.Name))
		}
		m.Response, m.Authoritative, m.Additionals = true, true, nil
		if v4 := ip.To4(); v4 != nil && q.Type == dnsmessage.TypeA {
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 1}, Body: &dnsmessage.AResource{A: [4]byte(v4)}}}
		}
		if out, err := m.Pack(); err == nil {
			_, _ = pc.WriteTo(out, from)
		}
	}
}
