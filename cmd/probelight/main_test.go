package main

import (
	"errors"
	"slices"
	"testing"
)

func TestListenNear(t *testing.T) {
	busy := map[string]bool{"127.0.0.1:8080": true, "127.0.0.1:8081": true}
	got := ""
	listen := func(a string) error {
		if busy[a] {
			return errors.New("in use")
		}
		got = a
		return nil
	}
	if err := listenNear("127.0.0.1:8080", false, listen); err != nil || got != "127.0.0.1:8082" {
		t.Fatalf("got %q, %v", got, err)
	}
	if listenNear("127.0.0.1:8080", true, listen) == nil {
		t.Fatal("an address the user chose must not be swapped for another")
	}
}

func TestTestBrowser(t *testing.T) {
	args := testBrowserArgs("/p", "0.0.0.0:8080", "KEY=", "about:blank")
	for _, want := range []string{"--proxy-server=http://127.0.0.1:8080", "--proxy-bypass-list=<-loopback>", "--ignore-certificate-errors-spki-list=KEY=", "--user-data-dir=/p"} {
		if !slices.Contains(args, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, bad := range []string{"--gpu-launcher=x", "file:///etc/passwd", "javascript:1", "example.com"} {
		if startTestBrowser(&chromium{"none", "/nonexistent"}, "/p", "127.0.0.1:1", "K", bad) == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}
