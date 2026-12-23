// Package report renders issues as HTML, Markdown, CSV or JSON.
package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/store"
)

// Build renders the issues that are still open. Findings the tester marked as
// false positives or fixed are left out.
func Build(all []*store.Issue, format string) (body []byte, contentType, filename string, err error) {
	issues := []*store.Issue{}
	for _, i := range all {
		if i.Status == "open" {
			issues = append(issues, i)
		}
	}
	stamp := time.Now().Format("20060102-150405")
	switch format {
	case "", "html":
		return []byte(renderHTML(issues)), "text/html; charset=utf-8", "probelight-report-" + stamp + ".html", nil
	case "md":
		return []byte(renderMD(issues)), "text/markdown; charset=utf-8", "probelight-report-" + stamp + ".md", nil
	case "json":
		b, err := json.MarshalIndent(issues, "", "  ")
		return b, "application/json", "probelight-issues-" + stamp + ".json", err
	case "csv":
		return renderCSV(issues), "text/csv", "probelight-issues-" + stamp + ".csv", nil
	}
	return nil, "", "", fmt.Errorf("unknown report format %q", format)
}

func counts(is []*store.Issue) map[string]int {
	m := map[string]int{}
	for _, i := range is {
		if i.Status == "open" {
			m[i.Severity]++
		}
	}
	return m
}

func renderCSV(is []*store.Issue) []byte {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"severity", "confidence", "name", "cwe", "origin", "path", "method", "param", "status", "detail", "evidence"})
	for _, i := range is {
		_ = w.Write([]string{i.Severity, i.Confidence, i.Name, strconv.Itoa(i.CWE), i.Origin, i.Path, i.Method, i.Param, i.Status, i.Detail, i.Evidence})
	}
	w.Flush()
	return b.Bytes()
}

func renderMD(is []*store.Issue) string {
	var b strings.Builder
	c := counts(is)
	fmt.Fprintf(&b, "# Probelight security report\n\n%s\n\n", time.Now().Format(time.RFC1123))
	fmt.Fprintf(&b, "High: %d · Medium: %d · Low: %d · Info: %d\n\n", c["high"], c["medium"], c["low"], c["info"])
	for _, i := range is {
		fmt.Fprintf(&b, "## %s — %s\n\n", strings.ToUpper(i.Severity), i.Name)
		fmt.Fprintf(&b, "- Confidence: %s\n- Location: `%s %s%s`\n", i.Confidence, i.Method, i.Origin, i.Path)
		if i.Param != "" {
			fmt.Fprintf(&b, "- Parameter: `%s`\n", i.Param)
		}
		if i.CWE != 0 {
			fmt.Fprintf(&b, "- CWE-%d\n", i.CWE)
		}
		fmt.Fprintf(&b, "\n%s\n\n", i.Detail)
		if i.Evidence != "" {
			fmt.Fprintf(&b, "**Evidence**\n\n```\n%s\n```\n\n", i.Evidence)
		}
		if i.Remediation != "" {
			fmt.Fprintf(&b, "**Remediation** %s\n\n", i.Remediation)
		}
	}
	return b.String()
}

func renderHTML(is []*store.Issue) string {
	var b strings.Builder
	c := counts(is)
	e := html.EscapeString
	b.WriteString(`<!doctype html><html><head><meta charset="utf-8"><title>Probelight report</title><style>
body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1a1a1a}
h1{margin-bottom:0} .sum{color:#555;margin:.5rem 0 2rem}
.issue{border:1px solid #ddd;border-radius:8px;padding:1rem 1.25rem;margin:1rem 0}
.sev{display:inline-block;padding:.1rem .5rem;border-radius:4px;color:#fff;font-size:.8rem;font-weight:600;text-transform:uppercase}
.high{background:#c0392b}.medium{background:#e67e22}.low{background:#2980b9}.info{background:#7f8c8d}
pre{background:#f6f6f6;padding:.75rem;border-radius:6px;overflow:auto;white-space:pre-wrap;word-break:break-all}
.loc{color:#444;font-family:ui-monospace,monospace;font-size:.9rem} dt{font-weight:600;margin-top:.5rem}
</style></head><body>`)
	fmt.Fprintf(&b, "<h1>Probelight security report</h1><div class=sum>%s<br>High: %d · Medium: %d · Low: %d · Info: %d</div>",
		e(time.Now().Format(time.RFC1123)), c["high"], c["medium"], c["low"], c["info"])
	if len(is) == 0 {
		b.WriteString("<p>No issues recorded.</p>")
	}
	for _, i := range is {
		fmt.Fprintf(&b, `<div class=issue><span class="sev %s">%s</span> <strong>%s</strong> <span class=loc>(%s confidence)</span>`,
			e(i.Severity), e(i.Severity), e(i.Name), e(i.Confidence))
		fmt.Fprintf(&b, `<div class=loc>%s %s%s`, e(i.Method), e(i.Origin), e(i.Path))
		if i.Param != "" {
			fmt.Fprintf(&b, " · param %s", e(i.Param))
		}
		if i.CWE != 0 {
			fmt.Fprintf(&b, " · CWE-%d", i.CWE)
		}
		b.WriteString("</div>")
		fmt.Fprintf(&b, "<p>%s</p>", e(i.Detail))
		if i.Evidence != "" {
			fmt.Fprintf(&b, "<dt>Evidence</dt><pre>%s</pre>", e(i.Evidence))
		}
		if i.Remediation != "" {
			fmt.Fprintf(&b, "<dt>Remediation</dt><p>%s</p>", e(i.Remediation))
		}
		b.WriteString("</div>")
	}
	b.WriteString("</body></html>")
	return b.String()
}
