package scan

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/oast"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

type Options struct {
	Passive     bool `json:"passive"`
	Active      bool `json:"active"`
	Crawl       bool `json:"crawl"`
	MaxPages    int  `json:"maxPages"`
	MaxRequests int  `json:"maxRequests"`
	Concurrency int  `json:"concurrency"`
}

func (o *Options) normalise() {
	if o.MaxPages <= 0 {
		o.MaxPages = 300
	}
	if o.MaxRequests <= 0 {
		o.MaxRequests = 50000
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 8
	}
	o.Concurrency = min(o.Concurrency, 32)
}

type Progress struct {
	Phase     string `json:"phase"` // crawl, audit, done, stopped
	Pages     int    `json:"pages"`
	Requests  int    `json:"requests"`
	Queued    int    `json:"queued"`
	Audited   int    `json:"audited"`
	Issues    int    `json:"issues"`
	Running   bool   `json:"running"`
	StartedAt int64  `json:"startedAt"`
	Message   string `json:"message"`
}

type Engine struct {
	Client *sender.Client
	Store  *store.Store
	OAST   *oast.Server
	Scope  func() store.Scope
	OnIssue func(*store.Issue)
	OnProgress func(Progress)

	mu       sync.Mutex
	cancel   context.CancelFunc
	progress Progress
}

func NewEngine(c *sender.Client, s *store.Store, o *oast.Server) *Engine {
	return &Engine{Client: c, Store: s, OAST: o, Scope: func() store.Scope { return nil },
		OnIssue: func(*store.Issue) {}, OnProgress: func(Progress) {}}
}

func (e *Engine) Progress() Progress { e.mu.Lock(); defer e.mu.Unlock(); return e.progress }
func (e *Engine) Running() bool      { e.mu.Lock(); defer e.mu.Unlock(); return e.progress.Running }

func (e *Engine) Stop() {
	e.mu.Lock()
	c := e.cancel
	e.mu.Unlock()
	if c != nil {
		c()
	}
}

func (e *Engine) setProgress(f func(*Progress)) {
	e.mu.Lock()
	f(&e.progress)
	p := e.progress
	e.mu.Unlock()
	e.OnProgress(p)
}

// Record is called for proxy traffic so passive checks run while browsing.
func (e *Engine) Record(f *store.Flow, req *httpmsg.Request, resp *httpmsg.Response) {
	for _, fn := range Passive(f, req, resp) {
		e.report(f.Target, req, fn)
	}
}

func (e *Engine) report(t sender.Target, req *httpmsg.Request, fn Finding) {
	i := &store.Issue{Type: fn.Type, Name: fn.Name, Severity: fn.Severity, Confidence: fn.Confidence,
		Origin: t.Origin(), Method: req.Method, Param: fn.Param, CWE: fn.CWE,
		Detail: fn.Detail, Evidence: fn.Evidence, Remediation: fn.Remedy, Req: fn.Req, Resp: fn.Resp}
	i.Path = req.Path()
	isNew, err := e.Store.AddIssue(i)
	if err == nil && isNew {
		e.setProgress(func(p *Progress) { p.Issues++ })
		e.OnIssue(i)
	}
}

// Start runs a scan against one target+prefix. It refuses to start unless the
// target is in scope.
func (e *Engine) Start(t sender.Target, prefix string, opt Options) error {
	opt.normalise()
	if !e.Scope().Contains(t, prefix) {
		return fmt.Errorf("%s%s is not in scope: add it before scanning", t.Origin(), prefix)
	}
	e.mu.Lock()
	if e.progress.Running {
		e.mu.Unlock()
		return fmt.Errorf("a scan is already running")
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.progress = Progress{Running: true, StartedAt: time.Now().UnixMilli(), Phase: "crawl"}
	e.mu.Unlock()
	go e.run(ctx, t, prefix, opt)
	return nil
}

func (e *Engine) run(ctx context.Context, t sender.Target, prefix string, opt Options) {
	defer func() {
		e.setProgress(func(p *Progress) {
			p.Running = false
			if ctx.Err() != nil {
				p.Phase = "stopped"
			} else {
				p.Phase = "done"
			}
		})
		e.mu.Lock()
		e.cancel = nil
		e.mu.Unlock()
	}()
	scope := e.Scope()
	var budget atomic.Int64
	budget.Store(int64(opt.MaxRequests))

	if opt.Crawl {
		n := Crawl(ctx, e.Client, e.Store, scope, t, prefix, opt.MaxPages, func(f *store.Flow, rq *httpmsg.Request, rs *httpmsg.Response) {
			budget.Add(-1)
			e.setProgress(func(p *Progress) { p.Pages++; p.Requests++ })
			if opt.Passive {
				for _, fn := range Passive(f, rq, rs) {
					e.report(f.Target, rq, fn)
				}
			}
		})
		_ = n
	}
	if !opt.Active {
		return
	}
	ids, err := e.Store.ScanSeeds(t, prefix)
	if err != nil {
		e.setProgress(func(p *Progress) { p.Message = "could not read captured requests: " + err.Error() })
		return
	}
	e.setProgress(func(p *Progress) { p.Phase = "audit"; p.Queued = len(ids) })

	jobs := make(chan int64)
	var wg sync.WaitGroup
	for w := 0; w < opt.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if ctx.Err() != nil {
					return
				}
				e.auditFlow(ctx, id, scope, &budget)
				e.setProgress(func(p *Progress) { p.Audited++ })
			}
		}()
	}
	for _, id := range ids {
		if ctx.Err() != nil || budget.Load() <= 0 {
			break
		}
		select {
		case <-ctx.Done():
		case jobs <- id:
		}
	}
	close(jobs)
	wg.Wait()
}

func (e *Engine) auditFlow(ctx context.Context, id int64, scope store.Scope, budget *atomic.Int64) {
	f, err := e.Store.Flow(id)
	if err != nil {
		return
	}
	req, err := httpmsg.ParseRequest(f.Req)
	if err != nil || !scope.Contains(f.Target, req.Path()) {
		return
	}
	points := insertionsWithHeaders(req)
	if len(points) == 0 {
		return
	}
	// Give this flow a slice of the shared budget, so one endpoint with many
	// parameters cannot starve the rest of the scan. The prober decrements
	// slice; whatever it does not spend is returned to the shared pool.
	slice := int(min(budget.Load(), 4000))
	if slice <= 0 {
		return
	}
	budget.Add(-int64(slice))
	local := slice
	defer func() { budget.Add(int64(max(local, 0))) }()
	p := &prober{ctx: ctx, client: e.Client, target: f.Target, oast: e.OAST, budget: &local}
	for _, ins := range points {
		if ctx.Err() != nil || local <= 0 {
			return
		}
		base := p.send(ins, ins.Value)
		for _, chk := range ActiveChecks {
			if ctx.Err() != nil || local <= 0 {
				return
			}
			for _, fn := range chk.Run(p, ins, base) {
				e.report(f.Target, req, fn)
			}
		}
	}
}

// Summary counts issues by severity for the dashboard.
func Summary(issues []*store.Issue) map[string]int {
	m := map[string]int{"high": 0, "medium": 0, "low": 0, "info": 0}
	for _, i := range issues {
		if i.Status == "open" {
			m[i.Severity]++
		}
	}
	return m
}

// SortIssues orders by severity then name for a stable report.
func SortIssues(is []*store.Issue) {
	rank := map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}
	sort.SliceStable(is, func(i, j int) bool {
		if is[i].Severity != is[j].Severity {
			return rank[is[i].Severity] < rank[is[j].Severity]
		}
		return is[i].Name < is[j].Name
	})
}

var _ = strings.TrimSpace
