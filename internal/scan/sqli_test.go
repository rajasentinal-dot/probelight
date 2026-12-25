package scan

import (
	"context"
	"database/sql"
	"fmt"
	"html"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

func sqlFindings(t *testing.T, h http.HandlerFunc, query string) []Finding {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	tgt, u, err := sender.TargetFromURL(srv.URL + "/?" + query)
	if err != nil {
		t.Fatal(err)
	}
	req := &httpmsg.Request{Method: "GET", Target: u.RequestURI(), Proto: "HTTP/1.1"}
	req.Headers.Set("Host", tgt.HostHeader())
	budget := 1000
	p := &prober{ctx: context.Background(), client: sender.New(), target: tgt, budget: &budget}
	ins := insertions(req)[0]
	return checkSQLi(p, ins, p.send(ins, ins.Value))
}

func productDB(t *testing.T) *sql.DB {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`CREATE TABLE products(id INT, name TEXT); INSERT INTO products VALUES (1,'Teapot'),(2,'Cup'),(7,'Tray')`); err != nil {
		t.Fatal(err)
	}
	return db
}

// rows runs a query and lists the names; errors are hidden from the page.
func rows(db *sql.DB, q string, args ...any) string {
	rs, err := db.Query(q, args...)
	if err != nil {
		return "Nothing here"
	}
	defer rs.Close()
	out := ""
	for rs.Next() {
		var n string
		_ = rs.Scan(&n)
		out += "<li>" + n + "</li>"
	}
	if out == "" {
		return "Nothing here"
	}
	return out
}

var filler = func() string {
	var b strings.Builder
	for i := range 900 {
		fmt.Fprintf(&b, "<p>Paragraph %d of the page around it</p>", i)
	}
	return b.String()
}()

func TestSQLiNumericFound(t *testing.T) {
	db := productDB(t)
	for name, sqlText := range map[string]string{
		"plain":    "SELECT name FROM products WHERE id = %s",
		"trailing": "SELECT name FROM products WHERE id = %s ORDER BY name LIMIT 5",
		"list":     "SELECT name FROM products WHERE id IN (%s)",
		"nested":   "SELECT name FROM products WHERE (id = %s) AND name <> ''",
		"double":   `SELECT name FROM products WHERE id = "%s"`,
	} {
		for page, around := range map[string]string{"short": "", "long": filler} {
			for _, echo := range []bool{false, true} {
				fs := sqlFindings(t, func(w http.ResponseWriter, r *http.Request) {
					id := r.URL.Query().Get("id")
					if echo {
						fmt.Fprintf(w, "<h1>Product %s</h1>", html.EscapeString(id))
					}
					fmt.Fprintf(w, "<ul>%s</ul>%s", rows(db, fmt.Sprintf(sqlText, id)), around)
				}, "id=7")
				if len(fs) != 1 {
					t.Errorf("%s query, %s page, echo %v: not found", name, page, echo)
				}
			}
		}
	}
}

func TestSQLiErrorTextFound(t *testing.T) {
	fs := sqlFindings(t, func(w http.ResponseWriter, r *http.Request) {
		if id := r.URL.Query().Get("id"); strings.Contains(id, "'") {
			fmt.Fprint(w, html.EscapeString(`Error: unrecognized token: "';"`))
		}
	}, "id=1")
	if len(fs) != 1 {
		t.Error("an encoded SQLite error was not recognised")
	}
}

func TestSQLiNumericTiming(t *testing.T) {
	defer func(d int) { sqlDelay = d }(sqlDelay)
	sqlDelay = 1
	// Always the same page, so only time can tell. A quote breaks the query.
	sleep := regexp.MustCompile(`^5 AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)x\)`)
	fs := sqlFindings(t, func(w http.ResponseWriter, r *http.Request) {
		if m := sleep.FindStringSubmatch(r.URL.Query().Get("id")); m != nil {
			n, _ := strconv.Atoi(m[1])
			time.Sleep(time.Duration(n) * time.Second)
		}
		fmt.Fprint(w, "<p>Thank you</p>")
	}, "id=5")
	if len(fs) != 1 || !strings.Contains(fs[0].Evidence, "SLEEP(1)") || len(fs[0].Resp) == 0 {
		t.Errorf("got %v", fs)
	}
}

func TestSQLiNumericSafe(t *testing.T) {
	db := productDB(t)
	lead := regexp.MustCompile(`^\d+`)
	var turn atomic.Int64
	for name, h := range map[string]http.HandlerFunc{
		"parameterised": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "<ul>%s</ul>", rows(db, "SELECT name FROM products WHERE id = ?", r.URL.Query().Get("id")))
		},
		"rejects text": func(w http.ResponseWriter, r *http.Request) {
			n, err := strconv.Atoi(r.URL.Query().Get("id"))
			if err != nil {
				http.Error(w, "bad id: "+r.URL.Query().Get("id"), 400)
				return
			}
			fmt.Fprintf(w, "<ul>%s</ul>", rows(db, "SELECT name FROM products WHERE id = ?", n))
		},
		"reads the leading digits": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "<ul>%s</ul>", rows(db, "SELECT name FROM products WHERE id = ?", lead.FindString(r.URL.Query().Get("id"))))
		},
		"echo": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "<h1>Results for %s</h1>%s", html.EscapeString(r.URL.Query().Get("id")), filler)
		},
		"word search": func(w http.ResponseWriter, r *http.Request) {
			seen := map[string]bool{}
			for _, f := range regexp.MustCompile(`\w+`).FindAllString(r.URL.Query().Get("id"), -1) {
				seen[f] = true
			}
			fmt.Fprintf(w, "%d words %s", len(seen), filler)
		},
		"takes turns": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "server %d %s", turn.Add(1)%2, filler)
		},
		"takes turns, very different": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, strings.Repeat([]string{"apples and pears ", "tin roof rust "}[turn.Add(1)%2], 20))
		},
		"clock": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%d %s", time.Now().UnixMilli()/2, filler)
		},
	} {
		if fs := sqlFindings(t, h, "id=1"); len(fs) != 0 {
			t.Errorf("%s: false positive: %s", name, fs[0].Evidence)
		}
	}
	// A page that varies at random agrees with every pair only by a rare chance.
	hits := 0
	for range 60 {
		hits += len(sqlFindings(t, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "advert %d %s", rand.IntN(2), filler)
		}, "id=1"))
	}
	if hits > 1 {
		t.Errorf("random page: %d of 60 reported", hits)
	}
}

func TestPassiveKeepsToScope(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/p.plproj")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := NewEngine(sender.New(), st, nil)
	req := &httpmsg.Request{Method: "GET", Target: "/", Proto: "HTTP/1.1"}
	resp, err := httpmsg.ParseResponse([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nhi"))
	if err != nil {
		t.Fatal(err)
	}
	found := func(host string) bool {
		tgt := sender.Target{Host: host, Port: 443, TLS: true}
		e.Record(store.NewFlow("proxy", tgt, req), req, resp)
		is, _ := st.Issues(false)
		for _, i := range is {
			if i.Origin == tgt.Origin() {
				return true
			}
		}
		return false
	}
	if !found("first.example") {
		t.Error("without a scope, every host is checked")
	}
	e.Scope = func() store.Scope { return store.Scope{{Host: "shop.example"}} }
	if !found("shop.example") || found("cdn.example") {
		t.Error("with a scope, only its hosts are checked")
	}
	if e.Scanned() {
		t.Error("browsing is not a scan")
	}
}
