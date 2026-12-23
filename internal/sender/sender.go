// Package sender delivers raw HTTP/1.1 requests with connection reuse.
package sender

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
)

type Target struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	TLS  bool   `json:"tls"`
}

func (t Target) Addr() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }
func (t Target) Scheme() string {
	if t.TLS {
		return "https"
	}
	return "http"
}

// HostHeader omits the port when it is the default for the scheme.
func (t Target) HostHeader() string {
	if (t.TLS && t.Port == 443) || (!t.TLS && t.Port == 80) {
		if strings.Contains(t.Host, ":") {
			return "[" + t.Host + "]"
		}
		return t.Host
	}
	return t.Addr()
}
func (t Target) Origin() string { return t.Scheme() + "://" + t.HostHeader() }

func TargetFromURL(raw string) (Target, *url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return Target{}, nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" {
		return Target{}, nil, fmt.Errorf("need an absolute http or https URL, got %q", raw)
	}
	t := Target{Host: u.Hostname(), TLS: u.Scheme == "https", Port: 80}
	if t.TLS {
		t.Port = 443
	}
	if p := u.Port(); p != "" {
		if t.Port, err = strconv.Atoi(p); err != nil {
			return t, nil, err
		}
	}
	return t, u, nil
}

type Conn struct {
	net.Conn
	BR *bufio.Reader
}

type Client struct {
	Timeout  time.Duration // whole exchange
	Verify   bool          // reject invalid upstream certificates
	Upstream string        // optional http://user:pass@host:port parent proxy

	mu   sync.Mutex
	idle map[Target][]idleConn
}

type idleConn struct {
	c  *Conn
	at time.Time
}

func New() *Client { return &Client{Timeout: 30 * time.Second, idle: map[Target][]idleConn{}} }

type Result struct {
	Resp     *httpmsg.Response
	Duration time.Duration // from request written to full response read
}

// Dial opens a connection to the target, through the parent proxy if one is set.
func (c *Client) Dial(ctx context.Context, t Target) (*Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	var nc net.Conn
	var err error
	if c.Upstream != "" {
		u, perr := url.Parse(c.Upstream)
		if perr != nil {
			return nil, perr
		}
		if nc, err = d.DialContext(ctx, "tcp", u.Host); err != nil {
			return nil, fmt.Errorf("parent proxy: %w", err)
		}
		auth := ""
		if u.User != nil {
			pw, _ := u.User.Password()
			auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pw)) + "\r\n"
		}
		_ = nc.SetDeadline(time.Now().Add(15 * time.Second))
		fmt.Fprintf(nc, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", t.Addr(), t.Addr(), auth)
		r, rerr := httpmsg.ReadResponseHead(bufio.NewReaderSize(nc, 16))
		if rerr != nil || r.Status != 200 {
			nc.Close()
			if rerr == nil {
				rerr = fmt.Errorf("status %d", r.Status)
			}
			return nil, fmt.Errorf("parent proxy refused the tunnel: %w", rerr)
		}
		_ = nc.SetDeadline(time.Time{})
	} else if nc, err = d.DialContext(ctx, "tcp", t.Addr()); err != nil {
		return nil, err
	}
	if t.TLS {
		cfg := &tls.Config{ServerName: t.Host, InsecureSkipVerify: !c.Verify, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS10}
		tc := tls.Client(nc, cfg)
		hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := tc.HandshakeContext(hctx); err != nil {
			nc.Close()
			return nil, fmt.Errorf("TLS handshake with %s: %w", t.Addr(), err)
		}
		nc = tc
	}
	return &Conn{nc, bufio.NewReaderSize(nc, 16<<10)}, nil
}

func (c *Client) get(t Target) *Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.idle[t]
	for len(l) > 0 {
		x := l[len(l)-1]
		l = l[:len(l)-1]
		c.idle[t] = l
		if time.Since(x.at) < 10*time.Second {
			return x.c
		}
		x.c.Close()
	}
	return nil
}

func (c *Client) put(t Target, cn *Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.idle[t]) >= 64 || cn.BR.Buffered() > 0 { // leftover bytes would desynchronise the next exchange
		cn.Close()
		return
	}
	c.idle[t] = append(c.idle[t], idleConn{cn, time.Now()})
}

// Send writes raw bytes verbatim and reads one response. fresh forces a new,
// unshared connection, which hand-crafted requests with odd framing need.
func (c *Client) Send(ctx context.Context, t Target, raw []byte, fresh bool) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	method, _, _ := strings.Cut(string(raw[:min(len(raw), 16)]), " ")
	for {
		var cn *Conn
		reused := false
		if !fresh {
			if cn = c.get(t); cn != nil {
				reused = true
			}
		}
		if cn == nil {
			var err error
			if cn, err = c.Dial(ctx, t); err != nil {
				return nil, err
			}
		}
		stop := context.AfterFunc(ctx, func() { cn.SetDeadline(time.Unix(1, 0)) })
		start := time.Now()
		_, werr := cn.Write(raw)
		if werr == nil {
			// A reused connection may have been closed by the server. No response
			// byte arrived, so retrying on a new connection is safe in practice.
			_, werr = cn.BR.Peek(1)
		}
		if werr != nil {
			stop()
			cn.Close()
			if reused && ctx.Err() == nil {
				continue
			}
			return nil, wrap(ctx, werr)
		}
		resp, closeAfter, err := httpmsg.ReadResponse(cn.BR, method)
		dur := time.Since(start)
		if !stop() || err != nil || closeAfter || fresh {
			cn.Close()
		} else {
			c.put(t, cn)
		}
		if err != nil && resp == nil {
			return nil, wrap(ctx, err)
		}
		return &Result{resp, dur}, nil
	}
}

func wrap(ctx context.Context, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("timed out: %w", ctx.Err())
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
