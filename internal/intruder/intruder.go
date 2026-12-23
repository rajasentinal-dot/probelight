// Package intruder sends a request template many times with payloads placed at
// marked positions.
package intruder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/tools"
)

const (
	Marker = "§" // positions look like §default§

	// SafeMarker is a private-use character that takes the place of Marker in a
	// template that contains it. The byte A7, which is § in Latin-1, is part of
	// many UTF-8 characters, so § is ambiguous in such a template.
	SafeMarker = "\ue000"
)

func markerOf(template string) string {
	if strings.Contains(template, SafeMarker) {
		return SafeMarker
	}
	return Marker
}

// Unmarked is the template with its position markers removed.
func Unmarked(template string) string {
	return strings.ReplaceAll(template, markerOf(template), "")
}

type PayloadSet struct {
	Kind    string   `json:"kind"` // list, numbers, chars, null
	List    []string `json:"list"`
	From    int      `json:"from"`
	To      int      `json:"to"`
	Step    int      `json:"step"`
	Pad     int      `json:"pad"`
	Charset string   `json:"charset"`
	MinLen  int      `json:"minLen"`
	MaxLen  int      `json:"maxLen"`
	Count   int      `json:"count"`
	Prefix  string   `json:"prefix"`
	Suffix  string   `json:"suffix"`
	Process []string `json:"process"` // Decoder operations applied in order
}

type Attack struct {
	Target      sender.Target `json:"target"`
	Template    string        `json:"template"` // latin-1 text, like the UI editors
	Mode        string        `json:"mode"`     // sniper, ram, pitchfork, cluster
	Sets        []PayloadSet  `json:"sets"`
	Concurrency int           `json:"concurrency"`
	DelayMS     int           `json:"delayMs"`
	Match       []string      `json:"match"`   // text to flag in responses
	Extract     string        `json:"extract"` // regular expression, first group is kept
	KeepLength  bool          `json:"keepLength"`
}

type Result struct {
	N        int      `json:"n"`
	Payloads []string `json:"payloads"`
	Position int      `json:"position"`
	Status   int      `json:"status"`
	Length   int      `json:"length"`
	Words    int      `json:"words"`
	MS       int64    `json:"ms"`
	Matches  []bool   `json:"matches"`
	Extract  string   `json:"extract"`
	Error    string   `json:"error"`
	Req      []byte   `json:"-"`
	Resp     []byte   `json:"-"`
}

const MaxRequests = 5_000_000

func (p *PayloadSet) size() (int, error) {
	switch p.Kind {
	case "list":
		return len(p.List), nil
	case "numbers":
		if p.Step <= 0 {
			p.Step = 1
		}
		if p.To < p.From {
			return 0, errors.New("the number range ends before it starts")
		}
		return (p.To-p.From)/p.Step + 1, nil
	case "chars":
		n, k := 0, len([]rune(p.Charset))
		if k == 0 || p.MinLen < 1 || p.MaxLen < p.MinLen {
			return 0, errors.New("brute force needs characters and a length range")
		}
		for l, c := 1, k; l <= p.MaxLen; l, c = l+1, c*k {
			if l >= p.MinLen {
				n += c
			}
			if n > MaxRequests {
				return n, nil
			}
		}
		return n, nil
	case "null":
		return p.Count, nil
	}
	return 0, fmt.Errorf("unknown payload type %q", p.Kind)
}

func (p *PayloadSet) at(i int) (string, error) {
	s := ""
	switch p.Kind {
	case "list":
		s = p.List[i]
	case "numbers":
		s = strconv.Itoa(p.From + i*p.Step)
		if len(s) < p.Pad {
			s = strings.Repeat("0", p.Pad-len(s)) + s
		}
	case "chars":
		cs := []rune(p.Charset)
		l, c := p.MinLen, 1
		for range p.MinLen {
			c *= len(cs)
		}
		for i >= c {
			i, l, c = i-c, l+1, c*len(cs)
		}
		r := make([]rune, l)
		for k := l - 1; k >= 0; k-- {
			r[k], i = cs[i%len(cs)], i/len(cs)
		}
		s = string(r)
	}
	s = p.Prefix + s + p.Suffix
	if len(p.Process) > 0 {
		out, err := tools.Chain([]byte(s), p.Process)
		if err != nil {
			return "", err
		}
		s = string(out[len(out)-1])
	}
	return s, nil
}

// Plan is a validated attack: request i can be built without the others.
type Plan struct {
	a        Attack
	parts    []string // text around the positions
	defaults []string
	sizes    []int
	Total    int
	re       *regexp.Regexp
}

func Prepare(a Attack) (*Plan, error) {
	p := &Plan{a: a}
	seg := strings.Split(a.Template, markerOf(a.Template))
	if len(seg)%2 == 0 {
		return nil, errors.New("the position markers § are not paired")
	}
	for i, s := range seg {
		if i%2 == 0 {
			p.parts = append(p.parts, s)
		} else {
			p.defaults = append(p.defaults, s)
		}
	}
	pos := len(p.defaults)
	need := 1
	if a.Mode == "pitchfork" || a.Mode == "cluster" {
		need = pos
	}
	if len(a.Sets) < need {
		return nil, fmt.Errorf("this attack needs %d payload sets", need)
	}
	for i := range a.Sets[:need] {
		n, err := p.a.Sets[i].size()
		if err != nil {
			return nil, fmt.Errorf("payload set %d: %w", i+1, err)
		}
		if n == 0 {
			return nil, fmt.Errorf("payload set %d is empty", i+1)
		}
		p.sizes = append(p.sizes, n)
	}
	if pos == 0 && a.Sets[0].Kind != "null" {
		return nil, errors.New("mark at least one position with §")
	}
	switch a.Mode {
	case "sniper":
		p.Total = p.sizes[0] * max(pos, 1)
	case "ram":
		p.Total = p.sizes[0]
	case "pitchfork":
		p.Total = p.sizes[0]
		for _, n := range p.sizes {
			p.Total = min(p.Total, n)
		}
	case "cluster":
		p.Total = 1
		for _, n := range p.sizes {
			if p.Total *= n; p.Total > MaxRequests {
				break
			}
		}
	default:
		return nil, fmt.Errorf("unknown attack mode %q", a.Mode)
	}
	if p.Total > MaxRequests {
		return nil, fmt.Errorf("the attack would send more than %d requests", MaxRequests)
	}
	if a.Extract != "" {
		var err error
		if p.re, err = regexp.Compile(a.Extract); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Build returns request i, its payloads and the targeted position (sniper only).
func (p *Plan) Build(i int) (string, []string, int, error) {
	vals := append([]string(nil), p.defaults...)
	var used []string
	where := -1
	var err error
	get := func(set, k int) string {
		s, e := p.a.Sets[set].at(k)
		if e != nil {
			err = e
		}
		used = append(used, s)
		return s
	}
	switch p.a.Mode {
	case "sniper":
		v := get(0, i%p.sizes[0])
		if len(vals) > 0 {
			where = i / p.sizes[0]
			vals[where] = v
		}
	case "ram":
		v := get(0, i)
		for k := range vals {
			vals[k] = v
		}
	case "pitchfork":
		for k := range vals {
			vals[k] = get(k, i)
		}
	case "cluster":
		for k := range vals {
			vals[k] = get(k, i%p.sizes[k])
			i /= p.sizes[k]
		}
	}
	var b strings.Builder
	for k, s := range p.parts {
		b.WriteString(s)
		if k < len(vals) {
			b.WriteString(vals[k])
		}
	}
	return b.String(), used, where, err
}

// Run sends everything and calls emit for each result, from many goroutines.
func (p *Plan) Run(ctx context.Context, c *sender.Client, toBytes func(string) []byte, emit func(*Result)) {
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(max(p.a.Concurrency, 1), 64) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				emit(p.one(ctx, c, toBytes, i))
			}
		}()
	}
loop:
	for i := range p.Total {
		if p.a.DelayMS > 0 && i > 0 {
			select {
			case <-ctx.Done():
				break loop
			case <-time.After(time.Duration(p.a.DelayMS) * time.Millisecond):
			}
		}
		select {
		case <-ctx.Done():
			break loop
		case jobs <- i:
		}
	}
	close(jobs)
	wg.Wait()
}

func (p *Plan) one(ctx context.Context, c *sender.Client, toBytes func(string) []byte, i int) *Result {
	text, used, where, err := p.Build(i)
	r := &Result{N: i + 1, Payloads: used, Position: where + 1, Matches: make([]bool, len(p.a.Match))}
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.Req = toBytes(text)
	if !p.a.KeepLength {
		if q, err := httpmsg.ParseRequest(r.Req); err == nil {
			q.FixLength()
			r.Req = q.Bytes()
		}
	}
	res, err := c.Send(ctx, p.a.Target, r.Req, p.a.KeepLength)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	body := res.Resp.Decoded()
	head := res.Resp.Head()
	r.Resp, r.Status, r.Length, r.Words, r.MS = append(head, res.Resp.Body...), res.Resp.Status, len(body), len(bytes.Fields(body)), res.Duration.Milliseconds()
	all := append(append([]byte(nil), res.Resp.Head()...), body...)
	for k, m := range p.a.Match {
		r.Matches[k] = m != "" && bytes.Contains(all, []byte(m))
	}
	if p.re != nil {
		if m := p.re.FindSubmatch(all); m != nil {
			r.Extract = string(m[len(m)-1])
		}
	}
	return r
}
