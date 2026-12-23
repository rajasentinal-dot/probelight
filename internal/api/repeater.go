// Package api is the local HTTP server and JSON API that the browser UI talks
// to. It also holds Repeater, which belongs to no other package.
package api

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

// Repeater sends a single hand-edited request and returns the response.
// Each exchange is saved to the project, so nothing the tester sent is lost.
type Repeater struct {
	client *sender.Client
	store  *store.Store
	onFlow func(*store.Flow)
}

type RepeatResult struct {
	Resp      string `json:"resp"` // latin-1
	Status    int    `json:"status"`
	MS        int64  `json:"ms"`
	Length    int    `json:"length"`
	Error     string `json:"error"`
	Truncated bool   `json:"truncated"`
	Decoded   string `json:"decoded"` // content encoding that was undone for display
	Flow      int64  `json:"flow"`    // id in the project's history
}

func (r *Repeater) Send(ctx context.Context, t sender.Target, raw []byte, fixLength bool) (*RepeatResult, *httpmsg.Response) {
	if fixLength {
		if q, err := httpmsg.ParseRequest(raw); err == nil {
			q.FixLength()
			raw = q.Bytes()
		}
	}
	var flow *store.Flow
	if q, err := httpmsg.ParseRequest(raw); err == nil {
		flow = store.NewFlow("repeater", t, q)
	} else { // deliberately malformed: keep the bytes
		flow = &store.Flow{TS: time.Now().UnixMilli(), Source: "repeater", Method: "?", Target: t, Path: "/"}
	}
	flow.Req = raw
	save := func() {
		if err := r.store.AddFlow(flow); err != nil {
			slog.Error("could not save a Repeater request to the project", "err", err)
			return
		}
		r.onFlow(flow)
	}
	res, err := r.client.Send(ctx, t, raw, true)
	if err != nil {
		flow.Error = err.Error()
		save()
		return &RepeatResult{Error: err.Error(), Flow: flow.ID}, nil
	}
	flow.SetResponse(res.Resp, res.Duration)
	save()
	return &RepeatResult{Flow: flow.ID, Status: res.Resp.Status, MS: res.Duration.Milliseconds(), Length: len(res.Resp.Body), Truncated: res.Resp.Truncated}, res.Resp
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
