package httpmsg

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

func TestRequestRoundTrip(t *testing.T) {
	raw := "POST /a?x=1 HTTP/1.1\r\nHost: h\r\nX-Dup: a\r\nX-Dup: b\r\nContent-Length: 5\r\n\r\nhello"
	r, err := ReadRequest(bufio.NewReader(strings.NewReader(raw)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if r.Method != "POST" || r.Target != "/a?x=1" || string(r.Body) != "hello" {
		t.Fatalf("%+v", r)
	}
	if got := r.Headers.Values("X-Dup"); len(got) != 2 || got[1] != "b" {
		t.Fatalf("dup headers lost: %v", got)
	}
	if !bytes.Equal(r.Bytes(), []byte(raw)) {
		t.Fatalf("round trip changed bytes:\n%q\n%q", raw, r.Bytes())
	}
}

func TestChunkedDechunk(t *testing.T) {
	raw := "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
	r, err := ReadRequest(bufio.NewReader(strings.NewReader(raw)), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if string(r.Body) != "hello world" {
		t.Fatalf("body %q", r.Body)
	}
	if r.Headers.Get("Content-Length") != "11" || r.Headers.Has("Transfer-Encoding") {
		t.Fatalf("framing not fixed: %s", r.Head())
	}
}

func TestResponseChunkedAndClose(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n"
	r, _, err := ReadResponse(bufio.NewReader(strings.NewReader(raw)), "GET")
	if err != nil || string(r.Body) != "abcd" {
		t.Fatalf("%q %v", r.Body, err)
	}
	raw2 := "HTTP/1.0 200 OK\r\n\r\nbody-until-close"
	r2, closeAfter, err := ReadResponse(bufio.NewReader(strings.NewReader(raw2)), "GET")
	if err != nil || string(r2.Body) != "body-until-close" || !closeAfter {
		t.Fatalf("%q close=%v %v", r2.Body, closeAfter, err)
	}
}

func TestHeaderSet(t *testing.T) {
	h := Headers{{"A", "1"}, {"B", "2"}, {"A", "3"}}
	h.Set("A", "9")
	if got := h.Values("A"); len(got) != 1 || got[0] != "9" {
		t.Fatalf("Set kept duplicates: %v", h)
	}
	h.Set("C", "4")
	if h.Get("C") != "4" {
		t.Fatal("Set did not append new header")
	}
}

func TestParseRequestBareLF(t *testing.T) {
	r, err := ParseRequest([]byte("GET /x HTTP/1.1\nHost: h\n\nbody"))
	if err != nil || r.Target != "/x" || string(r.Body) != "body" {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestInterimResponseSkipped(t *testing.T) {
	raw := "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok"
	r, _, err := ReadResponse(bufio.NewReader(strings.NewReader(raw)), "POST")
	if err != nil || r.Status != 201 || string(r.Body) != "ok" {
		t.Fatalf("status %d body %q err %v", r.Status, r.Body, err)
	}
}
