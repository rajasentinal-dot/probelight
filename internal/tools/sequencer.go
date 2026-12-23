package tools

import (
	"errors"
	"fmt"
	"math"
)

type SeqResult struct {
	Tokens        int      `json:"tokens"`
	Unique        int      `json:"unique"`
	MinLen        int      `json:"minLen"`
	MaxLen        int      `json:"maxLen"`
	EntropyBits   float64  `json:"entropyBits"` // estimated effective entropy per token
	ConstantChars int      `json:"constantChars"`
	Correlated    []string `json:"correlated"`
	Verdict       string   `json:"verdict"`
	Reliability   string   `json:"reliability"`
	Positions     []SeqPos `json:"positions"`
}

type SeqPos struct {
	Pos     int     `json:"pos"`
	Charset int     `json:"charset"`
	Bits    float64 `json:"bits"`
}

// Sequence estimates how unpredictable a sample of tokens is. It measures the
// entropy of each character position, then subtracts what an attacker gains
// from the previous token and the previous position. It gives an upper bound:
// it cannot see structure that a deterministic generator hides.
func Sequence(tokens []string) (*SeqResult, error) {
	if len(tokens) < 100 {
		return nil, errors.New("collect at least 100 tokens; 1,000 or more give a useful estimate")
	}
	r := &SeqResult{Tokens: len(tokens), MinLen: math.MaxInt, Correlated: []string{}}
	seen := map[string]bool{}
	for _, t := range tokens {
		seen[t] = true
		r.MinLen, r.MaxLen = min(r.MinLen, len(t)), max(r.MaxLen, len(t))
	}
	r.Unique = len(seen)
	n := float64(len(tokens))
	at := func(t string, i int) int {
		if i < len(t) {
			return int(t[i])
		}
		return 256
	}
	for i := 0; i < r.MaxLen; i++ {
		f := map[int]float64{}
		for _, t := range tokens {
			f[at(t, i)]++
		}
		h := entropy(f, n)
		if len(f) > 1 {
			h = min(h+float64(len(f)-1)/(2*n*math.Ln2), math.Log2(float64(len(f)))) // Miller-Madow correction
		}
		p := SeqPos{i, len(f), h}
		if len(f) == 1 {
			r.ConstantChars++
		} else {
			lossT := dependence(tokens, func(k int) (int, int, bool) {
				if k == 0 {
					return 0, 0, false
				}
				return at(tokens[k-1], i), at(tokens[k], i), true
			})
			lossP := 0.0
			if i > 0 {
				lossP = dependence(tokens, func(k int) (int, int, bool) { return at(tokens[k], i-1), at(tokens[k], i), true })
			}
			if loss := max(lossT, lossP); loss > 0 {
				p.Bits = max(0, h-loss)
				what := "the character before it"
				if lossT >= lossP {
					what = "the same position in the previous token"
				}
				r.Correlated = append(r.Correlated, fmt.Sprintf("Position %d depends on %s (%.1f bits lost)", i+1, what, loss))
			}
		}
		r.EntropyBits += p.Bits
		r.Positions = append(r.Positions, p)
	}
	if r.Unique < r.Tokens {
		// Collisions bound the entropy directly (birthday estimate).
		pairs := n * (n - 1) / 2
		r.EntropyBits = min(r.EntropyBits, math.Log2(pairs/float64(r.Tokens-r.Unique)))
	}
	switch {
	case r.EntropyBits >= 128:
		r.Verdict = "Excellent"
	case r.EntropyBits >= 64:
		r.Verdict = "Good: meets the usual 64-bit minimum for session tokens"
	case r.EntropyBits >= 32:
		r.Verdict = "Weak: below the usual 64-bit minimum for session tokens"
	default:
		r.Verdict = "Poor: tokens may be guessable"
	}
	switch {
	case r.Tokens < 1000:
		r.Reliability = "Low: fewer than 1,000 tokens"
	case r.Tokens < 5000:
		r.Reliability = "Moderate"
	default:
		r.Reliability = "Good"
	}
	return r, nil
}

func entropy(f map[int]float64, n float64) (h float64) {
	for _, c := range f {
		p := c / n
		h -= p * math.Log2(p)
	}
	return
}

// dependence returns the mutual information between two symbols in bits, or 0
// when a chi-squared (G) test does not reject independence.
func dependence(tokens []string, pick func(int) (int, int, bool)) float64 {
	a, b, ab, n := map[int]float64{}, map[int]float64{}, map[[2]int]float64{}, 0.0
	for k := range tokens {
		x, y, ok := pick(k)
		if !ok {
			continue
		}
		a[x]++
		b[y]++
		ab[[2]int{x, y}]++
		n++
	}
	df := float64((len(a) - 1) * (len(b) - 1))
	if df == 0 || n < 5*float64(len(a)*len(b)) { // too few samples to say anything
		if df == 0 || float64(len(ab)) > 0.2*n {
			return 0
		}
	}
	mi := 0.0
	for k, c := range ab {
		mi += c / n * math.Log2(c*n/(a[k[0]]*b[k[1]]))
	}
	g := 2 * n * mi * math.Ln2
	// Wilson-Hilferty normal approximation; z > 5 keeps false alarms rare over
	// the many positions tested.
	z := (math.Cbrt(g/df) - (1 - 2/(9*df))) / math.Sqrt(2/(9*df))
	if z < 5 {
		return 0
	}
	return max(0, mi-df/(2*n*math.Ln2))
}
