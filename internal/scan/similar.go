package scan

// similar returns how alike two response bodies are, from 0 to 1, comparing
// the multiset of 4-byte shingles (a Jaccard-style ratio). It is stable under
// small changes such as a reflected id or a timestamp, which lets boolean-based
// checks tell a genuine true/false divergence from page noise.
func similar(a, b string) float64 {
	if a == b {
		return 1
	}
	if len(a) < 4 || len(b) < 4 {
		return 0
	}
	fa, fb := shingles(a), shingles(b)
	inter, union := 0, 0
	for h, ca := range fa {
		cb := fb[h]
		inter += min(ca, cb)
		union += max(ca, cb)
	}
	for h, cb := range fb {
		if _, ok := fa[h]; !ok {
			union += cb
		}
	}
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

func shingles(s string) map[uint32]int {
	const prime = 16777619
	m := make(map[uint32]int, len(s))
	for i := 0; i+4 <= len(s); i++ {
		var g uint32
		for j := 0; j < 4; j++ {
			g = g*prime + uint32(s[i+j])
		}
		m[g]++
	}
	return m
}
