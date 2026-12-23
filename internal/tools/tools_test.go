package tools

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	mrand "math/rand/v2"
	"strings"
	"testing"
)

func TestSmartDecode(t *testing.T) {
	in := base64.StdEncoding.EncodeToString([]byte("a%3Cb%3E &lt;hello&gt;"))
	ops := Smart([]byte(in))
	out, err := Chain([]byte(in), ops)
	if err != nil || string(out[len(out)-1]) != "a<b> <hello>" {
		t.Fatalf("ops %v out %q err %v", ops, out, err)
	}
	if got := Smart([]byte("password")); len(got) != 0 {
		t.Fatalf("ordinary word decoded with %v", got)
	}
}

func TestRoundTrips(t *testing.T) {
	for _, p := range [][2]string{{"url-encode", "url-decode"}, {"url-encode-all", "url-decode"}, {"base64-encode", "base64-decode"}, {"base64url-encode", "base64-decode"}, {"hex-encode", "hex-decode"}, {"html-encode", "html-decode"}, {"unicode-encode", "unicode-decode"}, {"gzip", "gunzip"}} {
		in := "a'b\"<é😀>&%+ \n"
		out, err := Chain([]byte(in), p[:])
		if err != nil || string(out[1]) != in {
			t.Errorf("%v: %q %v", p, out, err)
		}
	}
}

func TestDiffReconstructs(t *testing.T) {
	r := mrand.New(mrand.NewPCG(1, 2))
	gen := func() string {
		var s strings.Builder
		for range r.IntN(40) {
			fmt.Fprintf(&s, "w%d%s", r.IntN(4), []string{" ", "\n", "<"}[r.IntN(3)])
		}
		return s.String()
	}
	for range 3000 {
		a, b := gen(), gen()
		for _, w := range []bool{true, false} {
			var x, y string
			for _, p := range Diff(a, b, w) {
				if p.Op != "add" {
					x += p.Text
				}
				if p.Op != "del" {
					y += p.Text
				}
			}
			if x != a || y != b {
				t.Fatalf("diff lost data:\n%q\n%q\n%q\n%q", a, x, b, y)
			}
		}
	}
}

func TestSequencer(t *testing.T) {
	var good, bad, counter []string
	for i := range 4000 {
		b := make([]byte, 16)
		rand.Read(b)
		good = append(good, hex.EncodeToString(b))
		bad = append(bad, fmt.Sprintf("sess-%04d", mrand.IntN(10000)))
		counter = append(counter, fmt.Sprintf("%08x", 0x12345+i))
	}
	g, _ := Sequence(good)
	if g.EntropyBits < 120 || g.EntropyBits > 128.01 {
		t.Errorf("random 128-bit tokens scored %.1f (%v)", g.EntropyBits, g.Correlated)
	}
	b, _ := Sequence(bad)
	if b.EntropyBits > 14 || b.EntropyBits < 12 {
		t.Errorf("13.3-bit tokens scored %.1f", b.EntropyBits)
	}
	c, _ := Sequence(counter)
	if c.EntropyBits > 5 {
		t.Errorf("a counter scored %.1f bits", c.EntropyBits)
	}
	if _, err := Sequence(good[:10]); err == nil {
		t.Error("small sample accepted")
	}
}

func TestCSRFEscapes(t *testing.T) {
	s, err := CSRFPoC("https://a.example/x?\"><b>", "POST", "application/x-www-form-urlencoded", []byte("a=%22%3E%3Cscript%3E"))
	if err != nil || strings.Contains(s, "<script>") || strings.Contains(s, "<b>") {
		t.Fatal(s, err)
	}
}
