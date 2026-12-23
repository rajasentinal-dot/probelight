package tools

import "strings"

type DiffPart struct {
	Op   string `json:"op"` // same, del, add
	Text string `json:"text"`
}

func tokens(s string, words bool) []string {
	if !words {
		return strings.SplitAfter(s, "\n")
	}
	var out []string
	start, class := 0, -1
	for i, r := range s {
		c := 0
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r > 127:
			c = 1
		case r == ' ' || r == '\t':
			c = 2
		default:
			c = 3 + i // punctuation always stands alone
		}
		if class >= 0 && c != class {
			out = append(out, s[start:i])
			start = i
		}
		class = c
	}
	return append(out, s[start:])
}

// Diff is Myers' algorithm with a cap on the edit distance. Past the cap the
// differing middle is reported as one replacement.
func Diff(a, b string, words bool) []DiffPart {
	x, y := tokens(a, words), tokens(b, words)
	pre := 0
	for pre < len(x) && pre < len(y) && x[pre] == y[pre] {
		pre++
	}
	suf := 0
	for suf < len(x)-pre && suf < len(y)-pre && x[len(x)-1-suf] == y[len(y)-1-suf] {
		suf++
	}
	var out []DiffPart
	push := func(op string, t ...string) {
		s := strings.Join(t, "")
		if s == "" {
			return
		}
		if n := len(out); n > 0 && out[n-1].Op == op {
			out[n-1].Text += s
			return
		}
		out = append(out, DiffPart{op, s})
	}
	push("same", x[:pre]...)
	middle(x[pre:len(x)-suf], y[pre:len(y)-suf], push)
	push("same", x[len(x)-suf:]...)
	return out
}

func middle(x, y []string, push func(string, ...string)) {
	const maxD = 1500
	n, m := len(x), len(y)
	v := map[int]int{1: 0}
	var trace []map[int]int
	found := false
outer:
	for d := 0; d <= n+m && d <= maxD; d++ {
		cp := make(map[int]int, d+1)
		for k := -d; k <= d; k += 2 {
			i := 0
			if k == -d || (k != d && v[k-1] < v[k+1]) {
				i = v[k+1]
			} else {
				i = v[k-1] + 1
			}
			j := i - k
			for i < n && j < m && x[i] == y[j] {
				i, j = i+1, j+1
			}
			v[k], cp[k] = i, i
			if i >= n && j >= m {
				trace = append(trace, cp)
				found = true
				break outer
			}
		}
		trace = append(trace, cp)
	}
	if !found {
		push("del", x...)
		push("add", y...)
		return
	}
	type step struct {
		op string
		t  string
	}
	var rev []step
	i, j := n, m
	for d := len(trace) - 1; d > 0; d-- {
		pv, k := trace[d-1], i-j
		pk := k - 1
		l, okl := pv[k-1]
		r, okr := pv[k+1]
		if k == -d || !okl || (k != d && okr && l < r) {
			pk = k + 1
		}
		pi := pv[pk]
		pj := pi - pk
		for i > pi && j > pj {
			rev = append(rev, step{"same", x[i-1]})
			i, j = i-1, j-1
		}
		if i > pi {
			rev = append(rev, step{"del", x[i-1]})
			i--
		} else if j > pj {
			rev = append(rev, step{"add", y[j-1]})
			j--
		}
	}
	for i > 0 && j > 0 {
		rev = append(rev, step{"same", x[i-1]})
		i, j = i-1, j-1
	}
	for k := len(rev) - 1; k >= 0; k-- {
		push(rev[k].op, rev[k].t)
	}
}
