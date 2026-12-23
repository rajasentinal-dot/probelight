// Command benchharness measures Probelight's scanner against the public OWASP
// Benchmark. It parses the benchmark's own crawler file for the exact request
// of each test case, audits that request with the real scan checks, and scores
// detections against expectedresults-1.2.csv. It never looks at test names, so
// the result reflects detection, not tuning to the suite.
package main

import (
	"context"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"os"
	"sort"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/scan"
	"github.com/rajasentinal-dot/probelight/internal/sender"
)

type suite struct {
	Tests []tc `xml:"benchmarkTest"`
}
type tc struct {
	URL       string  `xml:"URL,attr"`
	Name      string  `xml:"tcName,attr"`
	GetParam  []param `xml:"getparam"`
	FormParam []param `xml:"formparam"`
	Cookie    []param `xml:"cookie"`
	Header    []param `xml:"header"`
}
type param struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

// probelight check type -> benchmark category it counts for.
var typeToCat = map[string]string{
	"reflected-xss":        "xss",
	"sql-injection":        "sqli",
	"path-traversal":       "pathtraver",
	"os-command-injection": "cmdi",
}

func main() {
	xmlPath, csvPath := os.Args[1], os.Args[2]
	// Which categories to score (the ones Probelight actively tests for).
	scored := map[string]bool{"xss": true, "sqli": true, "pathtraver": true, "cmdi": true}

	xb, err := os.ReadFile(xmlPath)
	must(err)
	var s suite
	must(xml.Unmarshal(xb, &s))

	expected := map[string]struct {
		cat string
		vuln bool
	}{}
	cf, err := os.Open(csvPath)
	must(err)
	r := csv.NewReader(cf)
	r.FieldsPerRecord = -1
	recs, _ := r.ReadAll()
	for _, rec := range recs {
		if len(rec) < 3 || rec[0] == "" || strings.HasPrefix(rec[0], "#") {
			continue
		}
		expected[rec[0]] = struct {
			cat  string
			vuln bool
		}{rec[1], rec[2] == "true"}
	}

	client := sender.New()
	client.Timeout = 25 * time.Second

	type result struct {
		name string
		cats map[string]bool
	}
	var done int64
	results := make([]result, len(s.Tests))
	var wg sync.WaitGroup
	jobs := make(chan int)
	start := time.Now()
	for w := 0; w < 24; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				t := s.Tests[i]
				exp, ok := expected[t.Name]
				if !ok || !scored[exp.cat] {
					continue
				}
				found := auditTC(client, t)
				cats := map[string]bool{}
				for typ := range found {
					if c, ok := typeToCat[typ]; ok {
						cats[c] = true
					}
				}
				results[i] = result{t.Name, cats}
				n := atomic.AddInt64(&done, 1)
				if n%200 == 0 {
					fmt.Fprintf(os.Stderr, "  audited %d (%.0fs)\n", n, time.Since(start).Seconds())
				}
			}
		}()
	}
	for i := range s.Tests {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	// Score per category: a test counts as detected if the scanner reported the
	// matching category for it.
	type stat struct{ tp, fn, fp, tn int }
	per := map[string]*stat{}
	for cat := range scored {
		per[cat] = &stat{}
	}
	for _, res := range results {
		if res.name == "" {
			continue
		}
		exp := expected[res.name]
		st := per[exp.cat]
		detected := res.cats[exp.cat]
		switch {
		case exp.vuln && detected:
			st.tp++
		case exp.vuln && !detected:
			st.fn++
		case !exp.vuln && detected:
			st.fp++
		default:
			st.tn++
		}
	}
	cats := []string{}
	for c := range per {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	fmt.Printf("\n%-12s %6s %6s %6s %6s  %7s %7s %8s\n", "category", "TP", "FN", "FP", "TN", "TPR", "FPR", "Youden")
	var TP, FN, FP, TN int
	for _, c := range cats {
		st := per[c]
		tpr := ratio(st.tp, st.tp+st.fn)
		fpr := ratio(st.fp, st.fp+st.tn)
		fmt.Printf("%-12s %6d %6d %6d %6d  %6.1f%% %6.1f%%  %+7.3f\n", c, st.tp, st.fn, st.fp, st.tn, tpr*100, fpr*100, tpr-fpr)
		TP += st.tp; FN += st.fn; FP += st.fp; TN += st.tn
	}
	tpr := ratio(TP, TP+FN)
	fpr := ratio(FP, FP+TN)
	fmt.Printf("%-12s %6d %6d %6d %6d  %6.1f%% %6.1f%%  %+7.3f\n", "OVERALL", TP, FN, FP, TN, tpr*100, fpr*100, tpr-fpr)
	fmt.Printf("\nOWASP Benchmark score (Youden index, TPR-FPR) over scored categories: %.1f%%\n", (tpr-fpr)*100)
	fmt.Printf("Audited %d test cases in %.0fs\n", done, time.Since(start).Seconds())
}

func auditTC(client *sender.Client, t tc) map[string]bool {
	tgt, u, err := sender.TargetFromURL(t.URL)
	if err != nil {
		return nil
	}
	req := &httpmsg.Request{Proto: "HTTP/1.1"}
	req.Headers.Set("Host", tgt.HostHeader())
	req.Headers.Set("Accept", "*/*")
	// The OWASP Benchmark forms are POST. Java's getParameter reads the query
	// string and the body, so getparams go in the query and formparams in the
	// body; cookies and headers are set directly. The sink runs on POST; a GET
	// only renders the form.
	if len(t.GetParam) > 0 {
		q := u.Query()
		for _, p := range t.GetParam {
			q.Set(p.Name, p.Value)
		}
		u.RawQuery = q.Encode()
	}
	req.Method = "POST"
	req.Target = u.RequestURI()
	vals := []string{}
	for _, p := range t.FormParam {
		vals = append(vals, url.QueryEscape(p.Name)+"="+url.QueryEscape(p.Value))
	}
	req.Body = []byte(strings.Join(vals, "&"))
	req.Headers.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range t.Cookie {
		req.Headers.Add("Cookie", c.Name+"="+c.Value)
	}
	for _, h := range t.Header {
		req.Headers.Set(h.Name, h.Value)
	}
	req.FixLength()
	return scan.AuditForBench(context.Background(), client, tgt, req)
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}
func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
