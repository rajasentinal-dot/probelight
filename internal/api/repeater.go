// Package api is the local HTTP server and JSON API that the browser UI talks
// to. It also holds Repeater, which belongs to no other package.
package api

import (
	"context"
	"sync"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

// Repeater sends a single hand-edited request and returns the response.
type Repeater struct{ client *sender.Client }

type RepeatResult struct {
	Resp      string `json:"resp"` // latin-1
	Status    int    `json:"status"`
	MS        int64  `json:"ms"`
	Length    int    `json:"length"`
	Error     string `json:"error"`
	Truncated bool   `json:"truncated"`
}

func (r *Repeater) Send(ctx context.Context, t sender.Target, raw []byte, fixLength bool) (*RepeatResult, *httpmsg.Response) {
	if fixLength {
		if q, err := httpmsg.ParseRequest(raw); err == nil {
			q.FixLength()
			raw = q.Bytes()
		}
	}
	res, err := r.client.Send(ctx, t, raw, true)
	if err != nil {
		return &RepeatResult{Error: err.Error()}, nil
	}
	return &RepeatResult{Status: res.Resp.Status, MS: res.Duration.Milliseconds(), Length: len(res.Resp.Body), Truncated: res.Resp.Truncated}, res.Resp
}

// events is a simple server-sent-events hub.
type events struct {
	mu   sync.Mutex
	subs map[chan string]struct{}
}

func newEvents() *events { return &events{subs: map[chan string]struct{}{}} }

func (e *events) sub() chan string {
	ch := make(chan string, 256)
	e.mu.Lock()
	e.subs[ch] = struct{}{}
	e.mu.Unlock()
	return ch
}
func (e *events) unsub(ch chan string) {
	e.mu.Lock()
	delete(e.subs, ch)
	e.mu.Unlock()
	close(ch)
}
func (e *events) emit(s string) {
	e.mu.Lock()
	for ch := range e.subs {
		select {
		case ch <- s:
		default: // a slow client misses events rather than blocking the proxy
		}
	}
	e.mu.Unlock()
}

// recentFlow keeps the newest flows for the live history stream.
type recentFlow struct {
	ID   int64  `json:"id"`
	Flow *store.Flow
}

var _ = time.Now
