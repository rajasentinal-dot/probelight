package scan

import (
	"context"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
)

// AuditForBench audits every insertion point of req and returns the set of
// finding types produced. It exists so the benchmark harness exercises the
// exact same checks the scanner uses. It targets cookies and headers too,
// because the OWASP Benchmark injects through those.
func AuditForBench(ctx context.Context, c *sender.Client, t sender.Target, req *httpmsg.Request) map[string]bool {
	budget := 4000
	p := &prober{ctx: ctx, client: c, target: t, budget: &budget}
	out := map[string]bool{}
	for _, ins := range insertionsWithHeaders(req) {
		base := p.send(ins, ins.Value)
		for _, chk := range ActiveChecks {
			for _, f := range chk.Run(p, ins, base) {
				out[f.Type] = true
			}
		}
	}
	return out
}
