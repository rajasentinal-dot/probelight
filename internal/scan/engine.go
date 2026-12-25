package scan

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/oast"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/session"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

type Options struct {
	Passive     bool `json:"passive"`
	Active      bool `json:"active"`
	Crawl       bool `json:"crawl"`
	MaxPages    int  `json:"maxPages"`
	MaxRequests int  `json:"maxRequests"`
	Concurrency int  `json:"concurrency"`
	SignIn      bool `json:"signIn"` // use the project's sign-in settings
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
	Phase     string   `json:"phase"` // sign-in, crawl, audit, done, stopped, failed
	Pages     int      `json:"pages"`
	Requests  int      `json:"requests"`
	Queued    int      `json:"queued"`
	Audited   int      `json:"audited"`
	Issues    int      `json:"issues"`
	Running   bool     `json:"running"`
	StartedAt int64    `json:"startedAt"`
	Message   string   `json:"message"`
	SignIns   int      `json:"signIns"`  // 0 when the scan is not signed in
	Verified  string   `json:"verified"` // how a live session is recognised
	Skipped   []string `json:"skipped"`  // requests held back to protect the session
}

type Engine struct {
	Client     *sender.Client
	Store      *store.Store
	OAST       *oast.Server
	Scope      func() store.Scope
	SignIn     func() session.Config // current sign-in settings, with secrets
	OnIssue    func(*store.Issue)
	OnProgress func(Progress)

	mu       sync.Mutex
	cancel   context.CancelFunc
	progress Progress
}

func NewEngine(c *sender.Client, s *store.Store, o *oast.Server) *Engine {
	return &Engine{Client: c, Store: s, OAST: o, Scope: func() store.Scope { return nil },
		SignIn:  func() session.Config { return session.Config{} },
		OnIssue: func(*store.Issue) {}, OnProgress: func(Progress) {}}
}

func (e *Engine) Progress() Progress { e.mu.Lock(); defer e.mu.Unlock(); return e.progress }
func (e *Engine) Running() bool      { e.mu.Lock(); defer e.mu.Unlock(); return e.progress.Running }

// Scanned reports whether a scan was ever started in this project.
func (e *Engine) Scanned() bool {
	var v bool
	return e.Store.Load("scanned", &v) == nil && v
}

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

// Record is called for proxy traffic so passive checks run while browsing. Once
// the tester has set a scope, other hosts are not theirs to report on.
func (e *Engine) Record(f *store.Flow, req *httpmsg.Request, resp *httpmsg.Response) {
	if s := e.Scope(); s.Includes() && !s.Contains(f.Target, req.Path()) {
		return
	}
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
	scope := e.Scope()
	var sess *session.Session
	if opt.SignIn {
		cfg := e.SignIn()
		if !cfg.Enabled {
			return fmt.Errorf("set up the sign-in before starting a signed-in scan")
		}
		var err error
		if sess, err = session.New(e.Client, cfg, scope, t, prefix); err != nil {
			return err
		}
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
	if err := e.Store.Put("scanned", true); err != nil {
		slog.Warn("could not note that a scan ran", "err", err)
	}
	go e.run(ctx, t, prefix, opt, scope, sess)
	return nil
}

func (e *Engine) run(ctx context.Context, t sender.Target, prefix string, opt Options, scope store.Scope, sess *session.Session) {
	var failed error
	defer func() {
		e.setProgress(func(p *Progress) {
			p.Running = false
			if sess != nil {
				p.Skipped = sess.Skipped()
			}
			if failed != nil && ctx.Err() == nil {
				p.Phase, p.Message = "failed", failed.Error()
			} else if ctx.Err() != nil {
				p.Phase = "stopped"
			} else {
				p.Phase = "done"
			}
		})
		e.mu.Lock()
		e.cancel = nil
		e.mu.Unlock()
	}()
	var budget atomic.Int64
	budget.Store(int64(opt.MaxRequests))

	if sess != nil {
		e.setProgress(func(p *Progress) { p.Phase = "sign-in" })
		sess.OnSignIn = func(n int) { e.setProgress(func(p *Progress) { p.SignIns = n }) }
		info, err := sess.Start(ctx)
		if err != nil {
			failed = err
			return
		}
		e.setProgress(func(p *Progress) { p.Phase = "crawl"; p.Verified = info.How + " (" + info.CheckURL + ")" })
	}
	if opt.Crawl {
		_, err := Crawl(ctx, e.Client, sess, e.Store, scope, t, prefix, opt.MaxPages, func(f *store.Flow, rq *httpmsg.Request, rs *httpmsg.Response) {
			budget.Add(-1)
			e.setProgress(func(p *Progress) { p.Pages++; p.Requests++ })
			if opt.Passive {
				for _, fn := range Passive(f, rq, rs) {
					e.report(f.Target, rq, fn)
				}
			}
		})
		if err != nil {
			failed = err
			return
		}
	}
	if !opt.Active || ctx.Err() != nil {
		return
	}
	ids, err := e.Store.ScanSeeds(t, prefix, sess != nil)
	if err != nil {
		e.setProgress(func(p *Progress) { p.Message = "could not read captured requests: " + err.Error() })
		return
	}
	if sess != nil {
		ids = e.signedInSeeds(ids, sess)
	}
	e.setProgress(func(p *Progress) { p.Phase = "audit"; p.Queued = len(ids) })

	// actx also ends when the session is lost, which is a failure and not a
	// stop by the user.
	actx, giveUp := context.WithCancelCause(ctx)
	defer giveUp(nil)
	a := &auditor{e: e, sess: sess, scope: scope, budget: &budget, giveUp: giveUp, risky: map[string]bool{}}
	jobs := make(chan int64)
	var wg sync.WaitGroup
	for w := 0; w < opt.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if actx.Err() != nil {
					return
				}
				a.flow(actx, id)
				e.setProgress(func(p *Progress) { p.Audited++ })
			}
		}()
	}
	for _, id := range ids {
		if actx.Err() != nil || budget.Load() <= 0 {
			break
		}
		select {
		case <-actx.Done():
		case jobs <- id:
		}
	}
	close(jobs)
	wg.Wait()
	if actx.Err() != nil && ctx.Err() == nil {
		failed = context.Cause(actx)
	}
}

// signedInSeeds drops requests that a signed-in scan must not repeat, and
// repeats of one request that differ only in cookies and tokens: every sign-in
// brings new ones, so earlier scans would otherwise be audited again.
func (e *Engine) signedInSeeds(ids []int64, sess *session.Session) []int64 {
	seen := map[string]bool{}
	var out []int64
	for i := len(ids) - 1; i >= 0; i-- { // newest first
		f, err := e.Store.Flow(ids[i])
		if err != nil {
			continue
		}
		req, err := httpmsg.ParseRequest(f.Req)
		if err != nil || sess.Avoid(f.Target, req) != "" {
			continue
		}
		body := string(req.Body)
		if strings.Contains(strings.ToLower(req.Headers.Get("Content-Type")), "urlencoded") {
			ps := parseForm(body)
			for i := range ps {
				if session.IsTokenName(dec(ps[i].k)) {
					ps[i].v = ""
				}
			}
			body = qEncode(ps)
		}
		if key := req.Method + " " + req.Target + "\n" + body; !seen[key] {
			seen[key] = true
			out = append(out, ids[i])
		}
	}
	slices.Reverse(out)
	return out
}

// auditor runs the active checks of one scan.
type auditor struct {
	e      *Engine
	sess   *session.Session // nil when not signed in
	scope  store.Scope
	budget *atomic.Int64
	giveUp context.CancelCauseFunc

	// solo is held for writing by work that must be the only user of the
	// session, and for reading by all other work.
	solo  sync.RWMutex
	mu    sync.Mutex
	risky map[string]bool // header and cookie points that end the session
}

func (a *auditor) flow(ctx context.Context, id int64) {
	f, err := a.e.Store.Flow(id)
	if err != nil {
		return
	}
	req, err := httpmsg.ParseRequest(f.Req)
	if err != nil || !a.scope.Contains(f.Target, req.Path()) {
		return
	}
	points := insertionsWithHeaders(req)
	if len(points) == 0 {
		return
	}
	// Give this flow a slice of the shared budget, so one endpoint with many
	// parameters cannot starve the rest of the scan. The prober decrements
	// slice; whatever it does not spend is returned to the shared pool.
	slice := int(min(a.budget.Load(), 4000))
	if slice <= 0 {
		return
	}
	a.budget.Add(-int64(slice))
	local := slice
	defer func() { a.budget.Add(int64(max(local, 0))) }()
	p := &prober{ctx: ctx, client: a.e.Client, sess: a.sess, target: f.Target, oast: a.e.OAST, budget: &local}
	for _, ins := range points {
		if ctx.Err() != nil || local <= 0 {
			return
		}
		var found []Finding
		ended := false
		if a.sess == nil {
			found = runChecks(p, ins)
		} else if found, ended, err = a.signedIn(p, ins); err != nil {
			a.giveUp(err)
			return
		}
		for _, fn := range found {
			a.e.report(f.Target, req, fn)
		}
		if ended && ins.Kind != "header" && ins.Kind != "cookie" {
			// Is it the payloads, or the request whatever it carries?
			a.solo.Lock()
			_, ends, err := alone(ctx, a.sess, func() sent { return p.send(ins, ins.Value) })
			a.solo.Unlock()
			if err != nil {
				a.giveUp(err)
				return
			}
			if ends {
				a.sess.MarkEnder(f.Target, req)
				return
			}
		}
	}
}

func runChecks(p *prober, ins insertion) []Finding {
	var out []Finding
	base := p.send(ins, ins.Value)
	for _, chk := range ActiveChecks {
		if p.ctx.Err() != nil || *p.budget <= 0 {
			break
		}
		out = append(out, chk.Run(p, ins, base)...)
	}
	return out
}

// signedIn runs the checks and accepts their result only when the session was
// live throughout. A session that drops between two probes makes the pages
// differ, which could hide a flaw or imitate one. After a drop the checks run
// again; if that is disturbed too, they run with the session to themselves, and
// if it still drops, the payloads themselves end it. Then a finding counts when
// at least two of the runs made it.
func (a *auditor) signedIn(p *prober, ins insertion) (found []Finding, ended bool, err error) {
	point := ins.Kind + " " + ins.Name
	a.mu.Lock()
	risky := a.risky[point]
	a.mu.Unlock()
	if risky {
		return nil, false, nil
	}
	times := map[string]int{}
	for try := range 3 {
		if try < 2 {
			a.solo.RLock()
		} else {
			a.solo.Lock()
		}
		gen := a.sess.Gen()
		found = runChecks(p, ins)
		err = a.sess.Verify(p.ctx, gen)
		clean := a.sess.Gen() == gen
		if try < 2 {
			a.solo.RUnlock()
		} else {
			a.solo.Unlock()
		}
		if err != nil || clean {
			return found, false, err
		}
		for _, f := range found {
			times[f.Type]++
		}
	}
	if ins.Kind == "header" || ins.Kind == "cookie" {
		a.mu.Lock()
		a.risky[point] = true
		a.mu.Unlock()
	}
	kept := found[:0]
	for _, f := range found {
		if times[f.Type] >= 2 {
			kept = append(kept, f)
		}
	}
	return kept, true, nil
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
