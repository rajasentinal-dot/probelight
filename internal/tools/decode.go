// Package tools holds the pure functions behind Decoder, Comparer, Sequencer
// and the copy-as helpers.
package tools

import (
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Transforms maps an operation name to its function.
var Transforms = map[string]func([]byte) ([]byte, error){
	"url-encode":     func(b []byte) ([]byte, error) { return []byte(url.QueryEscape(string(b))), nil },
	"url-encode-all": func(b []byte) ([]byte, error) { return encodeAll(b, "%%%02X"), nil },
	"url-decode": func(b []byte) ([]byte, error) {
		s, err := url.QueryUnescape(string(b))
		return []byte(s), err
	},
	"base64-encode":    func(b []byte) ([]byte, error) { return []byte(base64.StdEncoding.EncodeToString(b)), nil },
	"base64url-encode": func(b []byte) ([]byte, error) { return []byte(base64.RawURLEncoding.EncodeToString(b)), nil },
	"base64-decode":    decodeB64,
	"hex-encode":       func(b []byte) ([]byte, error) { return []byte(hex.EncodeToString(b)), nil },
	"hex-decode": func(b []byte) ([]byte, error) {
		return hex.DecodeString(strings.NewReplacer(" ", "", "\n", "", "\r", "", ":", "", `\x`, "", "0x", "").Replace(string(b)))
	},
	"html-encode":    func(b []byte) ([]byte, error) { return []byte(html.EscapeString(string(b))), nil },
	"html-decode":    func(b []byte) ([]byte, error) { return []byte(html.UnescapeString(string(b))), nil },
	"unicode-encode": func(b []byte) ([]byte, error) { return unicodeEscape(b), nil },
	"unicode-decode": unicodeDecode,
	"gzip": func(b []byte) ([]byte, error) {
		var o bytes.Buffer
		w := gzip.NewWriter(&o)
		_, _ = w.Write(b)
		if err := w.Close(); err != nil {
			return nil, err
		}
		return o.Bytes(), nil
	},
	"gunzip": func(b []byte) ([]byte, error) {
		r, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		return io.ReadAll(io.LimitReader(r, 32<<20))
	},
	"md5":         func(b []byte) ([]byte, error) { h := md5.Sum(b); return []byte(hex.EncodeToString(h[:])), nil },
	"sha1":        func(b []byte) ([]byte, error) { h := sha1.Sum(b); return []byte(hex.EncodeToString(h[:])), nil },
	"sha256":      func(b []byte) ([]byte, error) { h := sha256.Sum256(b); return []byte(hex.EncodeToString(h[:])), nil },
	"sha512":      func(b []byte) ([]byte, error) { h := sha512.Sum512(b); return []byte(hex.EncodeToString(h[:])), nil },
	"upper":       func(b []byte) ([]byte, error) { return bytes.ToUpper(b), nil },
	"lower":       func(b []byte) ([]byte, error) { return bytes.ToLower(b), nil },
	"reverse":     func(b []byte) ([]byte, error) { return reverse(b), nil },
	"json-pretty": func(b []byte) ([]byte, error) { var o bytes.Buffer; err := json.Indent(&o, b, "", "  "); return o.Bytes(), err },
	"jwt-decode":  jwtDecode,
}

func encodeAll(b []byte, f string) []byte {
	var o bytes.Buffer
	for _, c := range b {
		fmt.Fprintf(&o, f, c)
	}
	return o.Bytes()
}

func reverse(b []byte) []byte {
	r := []rune(string(b))
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return []byte(string(r))
}

func unicodeEscape(b []byte) []byte {
	var o strings.Builder
	for _, r := range string(b) {
		if r > 0xffff {
			r -= 0x10000
			fmt.Fprintf(&o, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		} else {
			fmt.Fprintf(&o, `\u%04x`, r)
		}
	}
	return []byte(o.String())
}

var uesc = regexp.MustCompile(`(?:\\u[0-9a-fA-F]{4})+`)

func unicodeDecode(b []byte) ([]byte, error) {
	return uesc.ReplaceAllFunc(b, func(m []byte) []byte {
		var s string
		if json.Unmarshal([]byte(`"`+string(m)+`"`), &s) != nil {
			return m
		}
		return []byte(s)
	}), nil
}

func decodeB64(b []byte) ([]byte, error) {
	s := strings.NewReplacer("\n", "", "\r", "", " ", "", "-", "+", "_", "/").Replace(string(b))
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
}

func jwtDecode(b []byte) ([]byte, error) {
	p := strings.Split(strings.TrimSpace(string(b)), ".")
	if len(p) != 3 {
		return nil, errors.New("a JWT has three dot-separated parts")
	}
	var o bytes.Buffer
	for i, n := range []string{"header", "payload"} {
		d, err := decodeB64([]byte(p[i]))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		fmt.Fprintf(&o, "// %s\n", n)
		if err := json.Indent(&o, d, "", "  "); err != nil {
			return nil, fmt.Errorf("%s is not JSON", n)
		}
		o.WriteByte('\n')
	}
	fmt.Fprintf(&o, "// signature (not verified)\n%s\n", p[2])
	return o.Bytes(), nil
}

type Step struct {
	Op  string `json:"op"`
	Out string `json:"out"`
}

// Chain applies operations in order and returns each intermediate result.
func Chain(in []byte, ops []string) ([][]byte, error) {
	var out [][]byte
	for i, op := range ops {
		f := Transforms[op]
		if f == nil {
			return out, fmt.Errorf("step %d: unknown operation %q", i+1, op)
		}
		b, err := f(in)
		if err != nil {
			return out, fmt.Errorf("step %d (%s): %w", i+1, op, err)
		}
		out, in = append(out, b), b
	}
	return out, nil
}

var (
	reHex = regexp.MustCompile(`^(?:[0-9a-fA-F]{2}){4,}$`)
	reB64 = regexp.MustCompile(`^[A-Za-z0-9+/_-]{8,}={0,2}$`)
	rePct = regexp.MustCompile(`%[0-9a-fA-F]{2}`)
	reEnt = regexp.MustCompile(`&(?:#\d+|#x[0-9a-fA-F]+|lt|gt|amp|quot);`)
)

// Smart guesses the layers of encoding, at most eight.
func Smart(in []byte) (ops []string) {
	for len(ops) < 8 {
		s, op := strings.TrimSpace(string(in)), ""
		switch {
		case strings.Count(s, ".") == 2 && strings.HasPrefix(s, "eyJ"):
			op = "jwt-decode"
		case bytes.HasPrefix(in, []byte{0x1f, 0x8b}):
			op = "gunzip"
		case rePct.MatchString(s):
			op = "url-decode"
		case reEnt.MatchString(s):
			op = "html-decode"
		case strings.Contains(s, `\u`) && uesc.MatchString(s):
			op = "unicode-decode"
		case reHex.MatchString(s):
			op = "hex-decode"
		case reB64.MatchString(s):
			op = "base64-decode"
		}
		if op == "" {
			return
		}
		out, err := Transforms[op](in)
		if err != nil || bytes.Equal(out, in) {
			return
		}
		// Hex and Base64 also match ordinary words, so require readable output.
		if (op == "hex-decode" || op == "base64-decode") && !readable(out) {
			return
		}
		ops = append(ops, op)
		if op == "jwt-decode" {
			return
		}
		in = out
	}
	return
}

func readable(b []byte) bool {
	if bytes.HasPrefix(b, []byte{0x1f, 0x8b}) {
		return true
	}
	if !utf8.Valid(b) {
		return false
	}
	for _, c := range b {
		if c < 32 && c != '\n' && c != '\r' && c != '\t' || c == 127 {
			return false
		}
	}
	return len(b) > 0
}

// Curl renders a request as a command for a POSIX shell.
func Curl(origin, method, target string, headers [][2]string, body []byte) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	o := "curl -i --path-as-is -X " + q(method) + " " + q(origin+target)
	for _, h := range headers {
		switch strings.ToLower(h[0]) {
		case "content-length", "host":
			continue
		}
		o += " \\\n  -H " + q(h[0]+": "+h[1])
	}
	if len(body) > 0 {
		o += " \\\n  --data-binary " + q(string(body))
	}
	return o
}

// CSRFPoC builds a page that replays a form request cross-site.
func CSRFPoC(action, method, contentType string, body []byte) (string, error) {
	var o strings.Builder
	o.WriteString("<!doctype html>\n<html><body>\n")
	form := func(enc string, fields url.Values) {
		fmt.Fprintf(&o, "<form action=\"%s\" method=\"%s\"%s>\n", html.EscapeString(action), html.EscapeString(method), enc)
		for k, vs := range fields {
			for _, v := range vs {
				fmt.Fprintf(&o, "  <input type=\"hidden\" name=\"%s\" value=\"%s\">\n", html.EscapeString(k), html.EscapeString(v))
			}
		}
	}
	switch {
	case method == "GET":
		u, err := url.Parse(action)
		if err != nil {
			return "", err
		}
		q := u.Query()
		u.RawQuery = ""
		action = u.String()
		form("", q)
	case method != "POST":
		return "", fmt.Errorf("a cross-site form cannot send %s", method)
	case strings.HasPrefix(contentType, "application/x-www-form-urlencoded"), len(body) == 0:
		v, err := url.ParseQuery(string(body))
		if err != nil {
			return "", err
		}
		form("", v)
	case strings.HasPrefix(contentType, "text/plain"), strings.HasPrefix(contentType, "application/json"):
		// Sent as text/plain; works only if the server ignores the content type.
		form(` enctype="text/plain"`, url.Values{})
		b := strings.TrimSpace(string(body))
		if i := strings.LastIndexByte(b, '}'); i > 0 {
			fmt.Fprintf(&o, "  <input type=\"hidden\" name=\"%s\" value=\"%s\">\n", html.EscapeString(b[:i]+`,"pad":"`), html.EscapeString(`"}`))
		}
	default:
		return "", errors.New("a cross-site form cannot send " + strconv.Quote(contentType))
	}
	o.WriteString("  <input type=\"submit\" value=\"Submit request\">\n</form>\n</body></html>\n")
	return o.String(), nil
}
