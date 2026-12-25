// Package store is the project file: a single SQLite database.
package store

import (
	"bytes"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"modernc.org/sqlite"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
)

type Store struct{ db *sql.DB }

const schema = `
CREATE TABLE IF NOT EXISTS flows(
 id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL, method TEXT NOT NULL,
 host TEXT NOT NULL, port INTEGER NOT NULL, tls INTEGER NOT NULL, path TEXT NOT NULL, query TEXT NOT NULL,
 status INTEGER NOT NULL DEFAULT 0, mime TEXT NOT NULL DEFAULT '', length INTEGER NOT NULL DEFAULT 0,
 ms INTEGER NOT NULL DEFAULT 0, edited INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
 error TEXT NOT NULL DEFAULT '', req BLOB NOT NULL, resp BLOB);
CREATE INDEX IF NOT EXISTS flows_host ON flows(host,path);
CREATE TABLE IF NOT EXISTS ws(
 id INTEGER PRIMARY KEY, flow INTEGER NOT NULL REFERENCES flows(id) ON DELETE CASCADE, ts INTEGER NOT NULL,
 dir TEXT NOT NULL, op INTEGER NOT NULL, data BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS ws_flow ON ws(flow);
CREATE TABLE IF NOT EXISTS issues(
 id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, fp TEXT NOT NULL UNIQUE, body TEXT NOT NULL,
 req BLOB, resp BLOB, status TEXT NOT NULL DEFAULT 'open');
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);
PRAGMA user_version=1;`

func Open(path string) (*Store, error) {
	dsn := "file:" + (&url.URL{Path: path}).EscapedPath() + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	var v int
	if err := db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		db.Close()
		return nil, fmt.Errorf("open project %s: %w", path, err)
	}
	if v > 1 {
		db.Close()
		return nil, fmt.Errorf("project %s was made by a newer version", path)
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

type Flow struct {
	ID     int64  `json:"id"`
	TS     int64  `json:"ts"`
	Source string `json:"source"`
	Method string `json:"method"`
	sender.Target
	Path   string `json:"path"`
	Query  string `json:"query"`
	Status int    `json:"status"`
	Mime   string `json:"mime"`
	Length int64  `json:"length"`
	MS     int64  `json:"ms"`
	Edited bool   `json:"edited"`
	Note   string `json:"note"`
	Error  string `json:"error"`
	Req    []byte `json:"-"`
	Resp   []byte `json:"-"`

	Background bool `json:"-"` // the browser's own traffic, which is not saved
}

func (f *Flow) URL() string {
	u := f.Origin() + f.Path
	if f.Query != "" {
		u += "?" + f.Query
	}
	return u
}

func NewFlow(source string, t sender.Target, r *httpmsg.Request) *Flow {
	return &Flow{TS: time.Now().UnixMilli(), Source: source, Method: r.Method, Target: t, Path: r.Path(), Query: r.Query(), Req: r.Bytes()}
}

func (f *Flow) SetResponse(r *httpmsg.Response, d time.Duration) {
	f.Status, f.Mime, f.Length, f.MS, f.Resp = r.Status, r.ContentType(), int64(len(r.Body)), d.Milliseconds(), r.Bytes()
}

func (s *Store) AddFlow(f *Flow) error {
	r, err := s.db.Exec(`INSERT INTO flows(ts,source,method,host,port,tls,path,query,status,mime,length,ms,edited,note,error,req,resp) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		f.TS, f.Source, f.Method, f.Host, f.Port, f.TLS, f.Path, f.Query, f.Status, f.Mime, f.Length, f.MS, f.Edited, f.Note, f.Error, f.Req, f.Resp)
	if err == nil {
		f.ID, err = r.LastInsertId()
	}
	return err
}

const flowCols = "id,ts,source,method,host,port,tls,path,query,status,mime,length,ms,edited,note,error"

func scanFlow(sc interface{ Scan(...any) error }, extra ...any) (*Flow, error) {
	f := &Flow{}
	return f, sc.Scan(append([]any{&f.ID, &f.TS, &f.Source, &f.Method, &f.Host, &f.Port, &f.TLS, &f.Path, &f.Query, &f.Status, &f.Mime, &f.Length, &f.MS, &f.Edited, &f.Note, &f.Error}, extra...)...)
}

func (s *Store) Flow(id int64) (*Flow, error) {
	var rq, rs []byte
	f, err := scanFlow(s.db.QueryRow("SELECT "+flowCols+",req,resp FROM flows WHERE id=?", id), &rq, &rs)
	f.Req, f.Resp = rq, rs
	return f, err
}

func (s *Store) SetNote(id int64, note string) error {
	_, err := s.db.Exec("UPDATE flows SET note=? WHERE id=?", note, id)
	return err
}

type Query struct {
	Search string // matched in the URL, note and raw messages
	Source string
	Host   string
	Status int // 2 means 2xx
	Before int64
	Limit  int

	Sources  []string // any of these; empty means all
	Statuses []int    // any of these classes; 0 stands for "no response"
	Method   string
	Types    []string // any of the TypeOf classes
	Noted    bool
	Target   *sender.Target                   // exact origin
	Prefix   string                           // path prefix
	Keep     func(sender.Target, string) bool // extra filter on target and path, for example the scope
}

// typeSQL classifies responses the way testers filter them.
const typeSQL = `CASE
 WHEN mime LIKE '%html%' THEN 'html'
 WHEN mime LIKE '%json%' OR mime LIKE '%xml%' AND mime NOT LIKE '%svg%' THEN 'data'
 WHEN mime LIKE '%javascript%' OR mime LIKE '%ecmascript%' THEN 'script'
 WHEN mime LIKE 'text/css%' THEN 'css'
 WHEN mime LIKE 'image/%' THEN 'image'
 WHEN mime LIKE 'font/%' OR mime LIKE '%font%' OR mime LIKE 'audio/%' OR mime LIKE 'video/%' THEN 'media'
 ELSE 'other' END`

// marks returns "?,?,?" for n values.
func marks(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }

func anys[T any](v []T) []any {
	out := make([]any, len(v))
	for i := range v {
		out[i] = v[i]
	}
	return out
}

func init() {
	// pl_has(message, text) searches a stored message case-insensitively, after
	// undoing gzip and similar encodings in a response body.
	sqlite.MustRegisterDeterministicScalarFunction("pl_has", 2, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		msg, _ := args[0].([]byte)
		want, _ := args[1].(string)
		return messageHas(msg, []byte(want)), nil
	})
}

func messageHas(msg, lowerWant []byte) bool {
	if bytes.Contains(bytes.ToLower(msg), lowerWant) {
		return true
	}
	head, _ := httpmsg.SplitHead(msg)
	if !bytes.HasPrefix(msg, []byte("HTTP/")) || !bytes.Contains(bytes.ToLower(head), []byte("content-encoding:")) {
		return false
	}
	r, err := httpmsg.ParseResponse(msg)
	return err == nil && bytes.Contains(bytes.ToLower(r.Decoded()), lowerWant)
}

func like(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}

func (s *Store) Flows(q Query) ([]*Flow, error) {
	w, a := []string{"1=1"}, []any{}
	add := func(c string, v ...any) { w = append(w, c); a = append(a, v...) }
	if q.Search != "" {
		want := strings.ToLower(q.Search)
		add(`(host||path||'?'||query LIKE ? ESCAPE '\' OR note LIKE ? ESCAPE '\' OR pl_has(req,?) OR pl_has(resp,?))`, like(q.Search), like(q.Search), want, want)
	}
	if q.Source != "" {
		add("source=?", q.Source)
	}
	if q.Host != "" {
		add("host=?", q.Host)
	}
	if q.Status > 0 {
		add("status/100=?", q.Status)
	}
	if q.Before > 0 {
		add("id<?", q.Before)
	}
	if len(q.Sources) > 0 {
		add("source IN("+marks(len(q.Sources))+")", anys(q.Sources)...)
	}
	if len(q.Statuses) > 0 {
		add("status/100 IN("+marks(len(q.Statuses))+")", anys(q.Statuses)...)
	}
	if len(q.Types) > 0 {
		add(typeSQL+" IN("+marks(len(q.Types))+")", anys(q.Types)...)
	}
	if q.Method != "" {
		add("method=?", q.Method)
	}
	if q.Noted {
		add("note<>''")
	}
	if q.Target != nil {
		add("host=? AND port=? AND tls=?", q.Target.Host, q.Target.Port, q.Target.TLS)
	}
	if q.Prefix != "" {
		add("substr(path,1,length(?))=?", q.Prefix, q.Prefix)
	}
	if q.Limit <= 0 || q.Limit > 2000 {
		q.Limit = 500
	}
	rows, err := s.db.Query("SELECT "+flowCols+" FROM flows WHERE "+strings.Join(w, " AND ")+" ORDER BY id DESC", a...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Flow{}
	for len(out) < q.Limit && rows.Next() {
		f, err := scanFlow(rows)
		if err != nil {
			return nil, err
		}
		if q.Keep == nil || q.Keep(f.Target, f.Path) {
			out = append(out, f)
		}
	}
	return out, rows.Err()
}

// Counts returns the number of saved requests and WebSocket messages.
func (s *Store) Counts() (flows, ws int64, err error) {
	err = s.db.QueryRow("SELECT (SELECT count(*) FROM flows),(SELECT count(*) FROM ws)").Scan(&flows, &ws)
	return
}

type SiteEntry struct {
	Origin  string `json:"origin"`
	Host    string `json:"host"`
	Path    string `json:"path"`
	Methods string `json:"methods"`
	Count   int    `json:"count"`
	Last    int64  `json:"last"`
	Status  int    `json:"status"`
}

func (s *Store) SiteMap() ([]SiteEntry, error) {
	rows, err := s.db.Query(`SELECT host,port,tls,path,group_concat(DISTINCT method),count(*),max(id),status FROM flows WHERE source IN('proxy','crawler','signed-in','import') GROUP BY host,port,tls,path ORDER BY host,port,path LIMIT 20000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SiteEntry{}
	for rows.Next() {
		var e SiteEntry
		var t sender.Target
		if err := rows.Scan(&t.Host, &t.Port, &t.TLS, &e.Path, &e.Methods, &e.Count, &e.Last, &e.Status); err != nil {
			return nil, err
		}
		e.Origin, e.Host = t.Origin(), t.Host
		out = append(out, e)
	}
	return out, rows.Err()
}

// ScanSeeds returns the ids of captured requests under origin and path prefix.
// Pages found by a signed-in crawl carry that session's cookies, so they are
// only seeds for another signed-in scan.
func (s *Store) ScanSeeds(t sender.Target, prefix string, signedIn bool) ([]int64, error) {
	rows, err := s.db.Query(`SELECT max(id) FROM flows WHERE host=? AND port=? AND tls=? AND (source IN('proxy','crawler','import') OR ? AND source='signed-in') AND substr(path,1,length(?))=? GROUP BY method,path,query,req ORDER BY 1`, t.Host, t.Port, t.TLS, signedIn, prefix, prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

type WSMessage struct {
	ID   int64  `json:"id"`
	Flow int64  `json:"flow"`
	TS   int64  `json:"ts"`
	Dir  string `json:"dir"`
	Op   int    `json:"op"`
	Data []byte `json:"data"`
	URL  string `json:"url"`
}

func (s *Store) AddWS(m *WSMessage) error {
	if m.Data == nil {
		m.Data = []byte{}
	}
	r, err := s.db.Exec("INSERT INTO ws(flow,ts,dir,op,data) VALUES(?,?,?,?,?)", m.Flow, m.TS, m.Dir, m.Op, m.Data)
	if err == nil {
		m.ID, err = r.LastInsertId()
	}
	return err
}

func (s *Store) WS(limit int) ([]WSMessage, error) {
	rows, err := s.db.Query("SELECT w.id,w.flow,w.ts,w.dir,w.op,substr(w.data,1,65536),f.host||f.path FROM ws w JOIN flows f ON f.id=w.flow ORDER BY w.id DESC LIMIT ?", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WSMessage{}
	for rows.Next() {
		var m WSMessage
		if err := rows.Scan(&m.ID, &m.Flow, &m.TS, &m.Dir, &m.Op, &m.Data, &m.URL); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

type Issue struct {
	ID          int64  `json:"id"`
	TS          int64  `json:"ts"`
	Type        string `json:"type"` // stable machine name, for example "sqli"
	Name        string `json:"name"`
	Severity    string `json:"severity"`   // high, medium, low, info
	Confidence  string `json:"confidence"` // certain, firm, tentative
	Origin      string `json:"origin"`
	Path        string `json:"path"`
	Method      string `json:"method"`
	Param       string `json:"param"`
	CWE         int    `json:"cwe"`
	Detail      string `json:"detail"`
	Evidence    string `json:"evidence"`
	Remediation string `json:"remediation"`
	Status      string `json:"status"` // open, false_positive, fixed
	Req         []byte `json:"-"`
	Resp        []byte `json:"-"`
}

func (i *Issue) Fingerprint() string {
	return strings.Join([]string{i.Type, i.Origin, i.Path, i.Method, i.Param}, "\x00")
}

// AddIssue stores the issue and reports whether it is new.
func (s *Store) AddIssue(i *Issue) (bool, error) {
	if i.TS == 0 {
		i.TS = time.Now().UnixMilli()
	}
	i.Status = "open"
	b, err := json.Marshal(i)
	if err != nil {
		return false, err
	}
	r, err := s.db.Exec("INSERT INTO issues(ts,fp,body,req,resp) VALUES(?,?,?,?,?) ON CONFLICT(fp) DO NOTHING", i.TS, i.Fingerprint(), string(b), i.Req, i.Resp)
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	if n == 1 {
		i.ID, _ = r.LastInsertId()
	}
	return n == 1, nil
}

func readIssue(sc interface{ Scan(...any) error }) (*Issue, error) {
	i := &Issue{}
	var id int64
	var body, status string
	var rq, rs []byte
	if err := sc.Scan(&id, &body, &status, &rq, &rs); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(body), i); err != nil {
		return nil, err
	}
	i.ID, i.Status, i.Req, i.Resp = id, status, rq, rs
	return i, nil
}

func (s *Store) Issues(withMessages bool) ([]*Issue, error) {
	cols := "NULL,NULL"
	if withMessages {
		cols = "req,resp"
	}
	rows, err := s.db.Query("SELECT id,body,status," + cols + " FROM issues ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Issue{}
	for rows.Next() {
		i, err := readIssue(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) Issue(id int64) (*Issue, error) {
	return readIssue(s.db.QueryRow("SELECT id,body,status,req,resp FROM issues WHERE id=?", id))
}

func (s *Store) SetIssueStatus(id int64, status string) error {
	switch status {
	case "open", "false_positive", "fixed":
	default:
		return errors.New("unknown issue status")
	}
	_, err := s.db.Exec("UPDATE issues SET status=? WHERE id=?", status, id)
	return err
}

func (s *Store) Put(k string, v any) error {
	b, err := json.Marshal(v)
	if err == nil {
		_, err = s.db.Exec("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", k, string(b))
	}
	return err
}

// Load leaves v untouched when the key is absent.
func (s *Store) Load(k string, v any) error {
	var b string
	err := s.db.QueryRow("SELECT v FROM kv WHERE k=?", k).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(b), v)
}

// --- scope ---

type ScopeRule struct {
	Host    string `json:"host"` // exact, or *.example.com for the domain and its subdomains
	Port    int    `json:"port"` // 0 means any
	Path    string `json:"path"` // prefix, empty means any
	Exclude bool   `json:"exclude"`
}

type Scope []ScopeRule

func (r ScopeRule) match(t sender.Target, path string) bool {
	h, p := strings.ToLower(t.Host), strings.ToLower(r.Host)
	if d, ok := strings.CutPrefix(p, "*."); ok {
		if h != d && !strings.HasSuffix(h, "."+d) {
			return false
		}
	} else if h != p {
		return false
	}
	return (r.Port == 0 || r.Port == t.Port) && strings.HasPrefix(path, r.Path)
}

// Contains is false for an empty scope: active tools need an explicit target.
func (s Scope) Contains(t sender.Target, path string) bool {
	in := false
	for _, r := range s {
		if r.match(t, path) {
			if r.Exclude {
				return false
			}
			in = true
		}
	}
	return in
}

// Includes reports whether any rule puts something in scope.
func (s Scope) Includes() bool {
	for _, r := range s {
		if !r.Exclude {
			return true
		}
	}
	return false
}

func (s Scope) Validate() error {
	for _, r := range s {
		h := strings.TrimPrefix(r.Host, "*.")
		if h == "" || strings.ContainsAny(h, "*/ ?#@") {
			return fmt.Errorf("bad scope host %q: use example.com or *.example.com", r.Host)
		}
		if strings.HasPrefix(r.Host, "*.") && !strings.Contains(h, ".") {
			return fmt.Errorf("scope %q is too broad", r.Host)
		}
	}
	return nil
}
