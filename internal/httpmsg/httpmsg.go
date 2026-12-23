// Package httpmsg parses and serialises HTTP/1.x messages without normalising
// them. Header order, case and duplicates are preserved, because a security
// tester needs to see and send exactly what is on the wire.
package httpmsg

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// Limits that keep a hostile peer from exhausting memory.
const (
	MaxHeadBytes   = 1 << 20
	MaxCapture     = 10 << 20 // bytes of body kept in memory and in the project file
	MaxDecodedBody = 32 << 20 // guards against decompression bombs
)

var ErrHeadTooLarge = errors.New("message head is too large")

type Header struct{ Name, Value string }
type Headers []Header

func (h Headers) Get(name string) string {
	for _, x := range h {
		if strings.EqualFold(x.Name, name) {
			return x.Value
		}
	}
	return ""
}

func (h Headers) Has(name string) bool {
	for _, x := range h {
		if strings.EqualFold(x.Name, name) {
			return true
		}
	}
	return false
}

func (h Headers) Values(name string) []string {
	var out []string
	for _, x := range h {
		if strings.EqualFold(x.Name, name) {
			out = append(out, x.Value)
		}
	}
	return out
}

// Set replaces the first occurrence in place, removes later duplicates, and
// appends when the header is absent.
func (h *Headers) Set(name, value string) {
	out, done := (*h)[:0:0], false
	for _, x := range *h {
		if strings.EqualFold(x.Name, name) {
			if !done {
				out = append(out, Header{x.Name, value})
				done = true
			}
			continue
		}
		out = append(out, x)
	}
	if !done {
		out = append(out, Header{name, value})
	}
	*h = out
}

func (h *Headers) Add(name, value string) { *h = append(*h, Header{name, value}) }

func (h *Headers) Del(name string) {
	out := (*h)[:0:0]
	for _, x := range *h {
		if !strings.EqualFold(x.Name, name) {
			out = append(out, x)
		}
	}
	*h = out
}

func (h Headers) write(b *bytes.Buffer) {
	for _, x := range h {
		b.WriteString(x.Name)
		b.WriteString(": ")
		b.WriteString(x.Value)
		b.WriteString("\r\n")
	}
}

type Request struct {
	Method, Target, Proto string
	Headers               Headers
	Body                  []byte
}

type Response struct {
	Proto     string
	Status    int
	Reason    string
	Headers   Headers
	Body      []byte // transfer-decoded, still content-encoded
	Truncated bool   // the body was longer than MaxCapture
}

func (r *Request) Clone() *Request {
	c := *r
	c.Headers = append(Headers(nil), r.Headers...)
	c.Body = append([]byte(nil), r.Body...)
	return &c
}

func (r *Request) Head() []byte {
	var b bytes.Buffer
	b.WriteString(r.Method + " " + r.Target + " " + r.Proto + "\r\n")
	r.Headers.write(&b)
	b.WriteString("\r\n")
	return b.Bytes()
}

func (r *Request) Bytes() []byte { return append(r.Head(), r.Body...) }

// FixLength makes the framing headers match the body.
func (r *Request) FixLength() {
	r.Headers.Del("Transfer-Encoding")
	if len(r.Body) > 0 || r.Headers.Has("Content-Length") || r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" {
		r.Headers.Set("Content-Length", strconv.Itoa(len(r.Body)))
	}
}

// Path returns the path without the query; Query returns the raw query.
func (r *Request) Path() string  { p, _, _ := strings.Cut(r.Target, "?"); return p }
func (r *Request) Query() string { _, q, _ := strings.Cut(r.Target, "?"); return q }

func (r *Response) Head() []byte {
	var b bytes.Buffer
	b.WriteString(r.Proto + " " + strconv.Itoa(r.Status))
	if r.Reason != "" {
		b.WriteString(" " + r.Reason)
	}
	b.WriteString("\r\n")
	r.Headers.write(&b)
	b.WriteString("\r\n")
	return b.Bytes()
}

func (r *Response) Bytes() []byte { return append(r.Head(), r.Body...) }

// ContentType returns the lower-case media type without parameters.
func (r *Response) ContentType() string {
	t, _, _ := strings.Cut(r.Headers.Get("Content-Type"), ";")
	return strings.ToLower(strings.TrimSpace(t))
}

// Decoded returns the body with Content-Encoding removed. When decoding fails
// it returns what could be read, or the original bytes.
func (r *Response) Decoded() []byte { return DecodeBody(r.Body, r.Headers.Get("Content-Encoding")) }

func DecodeBody(body []byte, encoding string) []byte {
	encs := strings.Split(strings.ToLower(encoding), ",")
	for i := len(encs) - 1; i >= 0; i-- {
		var rd io.Reader
		var err error
		src := bytes.NewReader(body)
		switch strings.TrimSpace(encs[i]) {
		case "gzip", "x-gzip":
			rd, err = gzip.NewReader(src)
		case "deflate":
			if rd, err = zlib.NewReader(src); err != nil {
				rd, err = flate.NewReader(bytes.NewReader(body)), nil
			}
		case "br":
			rd = brotli.NewReader(src)
		case "zstd":
			var z *zstd.Decoder
			if z, err = zstd.NewReader(src, zstd.WithDecoderMaxMemory(MaxDecodedBody), zstd.WithDecoderConcurrency(1)); err == nil {
				defer z.Close()
				rd = z
			}
		default:
			continue
		}
		if err != nil {
			return body
		}
		out, err := io.ReadAll(io.LimitReader(rd, MaxDecodedBody))
		if err != nil && len(out) == 0 {
			return body
		}
		body = out
	}
	return body
}

func readLine(br *bufio.Reader, budget *int) (string, error) {
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		*budget -= len(part)
		if *budget < 0 {
			return "", ErrHeadTooLarge
		}
		line = append(line, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if err == io.EOF && len(line) > 0 {
				err = io.ErrUnexpectedEOF
			}
			return "", err
		}
		return strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r"), nil
	}
}

func readHeaders(br *bufio.Reader, budget *int) (Headers, error) {
	var h Headers
	for {
		l, err := readLine(br, budget)
		if err != nil {
			return nil, err
		}
		if l == "" {
			return h, nil
		}
		if (l[0] == ' ' || l[0] == '\t') && len(h) > 0 { // obsolete folding
			h[len(h)-1].Value += " " + strings.TrimSpace(l)
			continue
		}
		n, v, _ := strings.Cut(l, ":")
		h = append(h, Header{n, strings.TrimSpace(v)})
	}
}

// ReadRequestHead reads the request line and headers only.
func ReadRequestHead(br *bufio.Reader) (*Request, error) {
	budget := MaxHeadBytes
	l, err := readLine(br, &budget)
	for err == nil && l == "" { // tolerate stray blank lines between requests
		l, err = readLine(br, &budget)
	}
	if err != nil {
		return nil, err
	}
	first, last := strings.IndexByte(l, ' '), strings.LastIndexByte(l, ' ')
	if first <= 0 || last <= first || !strings.HasPrefix(l[last+1:], "HTTP/") {
		return nil, fmt.Errorf("malformed request line %q", clip(l, 80))
	}
	r := &Request{Method: l[:first], Target: l[first+1 : last], Proto: l[last+1:]}
	r.Headers, err = readHeaders(br, &budget)
	return r, err
}

// ReadRequest reads a full request. Chunked bodies are de-chunked and given a
// Content-Length, so that the body can be edited.
func ReadRequest(br *bufio.Reader, maxBody int64) (*Request, error) {
	r, err := ReadRequestHead(br)
	if err != nil {
		return nil, err
	}
	return r, ReadRequestBody(br, r, maxBody)
}

func ReadRequestBody(br *bufio.Reader, r *Request, maxBody int64) error {
	rd, err := bodyReader(br, r.Headers, false)
	if err != nil || rd == nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(rd, maxBody+1))
	if err != nil {
		return err
	}
	if int64(len(b)) > maxBody {
		return fmt.Errorf("request body is larger than %d bytes", maxBody)
	}
	r.Body = b
	if r.Headers.Has("Transfer-Encoding") {
		r.FixLength()
	}
	return nil
}

// bodyReader returns nil when the message has no body.
func bodyReader(br *bufio.Reader, h Headers, untilClose bool) (io.Reader, error) {
	if te := h.Values("Transfer-Encoding"); len(te) > 0 && strings.Contains(strings.ToLower(strings.Join(te, ",")), "chunked") {
		return &chunked{br: br}, nil
	}
	if cl := h.Get("Content-Length"); cl != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(cl), 10, 64)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("bad Content-Length %q", clip(cl, 40))
		}
		if n == 0 {
			return nil, nil
		}
		return &exact{br, n}, nil
	}
	if untilClose {
		return br, nil
	}
	return nil, nil
}

type exact struct {
	r io.Reader
	n int64
}

func (e *exact) Read(p []byte) (int, error) {
	if e.n == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > e.n {
		p = p[:e.n]
	}
	n, err := e.r.Read(p)
	e.n -= int64(n)
	if err == io.EOF && e.n > 0 {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

type chunked struct {
	br   *bufio.Reader
	left int64
	mid  bool
	done bool
}

func (c *chunked) Read(p []byte) (int, error) {
	if c.done {
		return 0, io.EOF
	}
	if c.left == 0 {
		budget := MaxHeadBytes
		if c.mid {
			if _, err := readLine(c.br, &budget); err != nil {
				return 0, err
			}
		}
		l, err := readLine(c.br, &budget)
		if err != nil {
			return 0, err
		}
		s, _, _ := strings.Cut(l, ";")
		n, err := strconv.ParseInt(strings.TrimSpace(s), 16, 63)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("bad chunk size %q", clip(l, 40))
		}
		if n == 0 {
			c.done = true
			if _, err := readHeaders(c.br, &budget); err != nil { // trailers
				return 0, err
			}
			return 0, io.EOF
		}
		c.left, c.mid = n, true
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.br.Read(p)
	c.left -= int64(n)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// ReadResponseHead reads one response head, skipping interim 1xx responses
// other than 101.
func ReadResponseHead(br *bufio.Reader) (*Response, error) {
	for {
		budget := MaxHeadBytes
		l, err := readLine(br, &budget)
		if err != nil {
			return nil, err
		}
		parts := strings.SplitN(l, " ", 3)
		if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
			return nil, fmt.Errorf("malformed status line %q", clip(l, 80))
		}
		code, err := strconv.Atoi(parts[1])
		if err != nil {
			return nil, fmt.Errorf("malformed status line %q", clip(l, 80))
		}
		r := &Response{Proto: parts[0], Status: code}
		if len(parts) == 3 {
			r.Reason = parts[2]
		}
		if r.Headers, err = readHeaders(br, &budget); err != nil {
			return nil, err
		}
		if code >= 100 && code < 200 && code != 101 {
			continue
		}
		return r, nil
	}
}

// ResponseBody returns the transfer-decoded body reader, or nil for none.
// closeAfter reports that the connection cannot be reused.
func ResponseBody(br *bufio.Reader, r *Response, method string) (rd io.Reader, closeAfter bool, err error) {
	closeAfter = strings.Contains(strings.ToLower(r.Headers.Get("Connection")), "close") ||
		(r.Proto == "HTTP/1.0" && !strings.Contains(strings.ToLower(r.Headers.Get("Connection")), "keep-alive"))
	if method == "HEAD" || r.Status == 204 || r.Status == 304 || r.Status < 200 {
		return nil, closeAfter, nil
	}
	framed := r.Headers.Has("Content-Length") || r.Headers.Has("Transfer-Encoding")
	rd, err = bodyReader(br, r.Headers, true)
	return rd, closeAfter || !framed, err
}

// ReadResponse reads a full response, capturing at most MaxCapture body bytes.
func ReadResponse(br *bufio.Reader, method string) (*Response, bool, error) {
	r, err := ReadResponseHead(br)
	if err != nil {
		return nil, true, err
	}
	rd, closeAfter, err := ResponseBody(br, r, method)
	if err != nil || rd == nil {
		return r, closeAfter, err
	}
	r.Body, err = io.ReadAll(io.LimitReader(rd, MaxCapture))
	if err != nil {
		return r, true, err
	}
	if len(r.Body) == MaxCapture {
		r.Truncated, closeAfter = true, true
	}
	return r, closeAfter, nil
}

// ParseRequest parses an edited request. It accepts bare LF line endings and
// takes everything after the blank line as the body, whatever the framing
// headers claim.
func ParseRequest(raw []byte) (*Request, error) {
	head, body := SplitHead(raw)
	r, err := ReadRequestHead(bufio.NewReader(bytes.NewReader(append(head, "\r\n\r\n"...))))
	if err != nil {
		return nil, err
	}
	r.Body = append([]byte(nil), body...)
	return r, nil
}

// ParseResponse parses a stored response (body already transfer-decoded).
func ParseResponse(raw []byte) (*Response, error) {
	head, body := SplitHead(raw)
	r, err := ReadResponseHead(bufio.NewReader(bytes.NewReader(append(head, "\r\n\r\n"...))))
	if err != nil {
		return nil, err
	}
	r.Body = append([]byte(nil), body...)
	return r, nil
}

// SplitHead splits at the first blank line and returns a private copy of the head.
func SplitHead(raw []byte) (head, body []byte) {
	i, j := bytes.Index(raw, []byte("\r\n\r\n")), bytes.Index(raw, []byte("\n\n"))
	switch {
	case i >= 0 && (j < 0 || i < j):
		return append([]byte(nil), raw[:i]...), raw[i+4:]
	case j >= 0:
		return append([]byte(nil), raw[:j]...), raw[j+2:]
	}
	return bytes.TrimRight(append([]byte(nil), raw...), "\r\n"), nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
