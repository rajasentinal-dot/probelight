// Command probelight is an open-source web security testing tool: an
// intercepting proxy, Repeater, Intruder, a passive and active scanner,
// Decoder, Comparer and Sequencer, driven from a local browser UI.
//
// Probelight only ever sends active traffic to targets you place in scope.
// Use it only against systems you are authorized to test.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	"github.com/rajasentinal-dot/probelight/internal/api"
	"github.com/rajasentinal-dot/probelight/internal/certs"
	"github.com/rajasentinal-dot/probelight/internal/oast"
	"github.com/rajasentinal-dot/probelight/internal/proxy"
	"github.com/rajasentinal-dot/probelight/internal/scan"
	"github.com/rajasentinal-dot/probelight/internal/sender"
	"github.com/rajasentinal-dot/probelight/internal/session"
	"github.com/rajasentinal-dot/probelight/internal/store"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "probelight:", err)
		os.Exit(1)
	}
}

func dataDir() string {
	if d := os.Getenv("PROBELIGHT_HOME"); d != "" {
		return d
	}
	base, err := os.UserConfigDir()
	if err != nil {
		base, _ = os.UserHomeDir()
	}
	return filepath.Join(base, "probelight")
}

func run() error {
	var (
		proxyAddr = flag.String("proxy", "127.0.0.1:8080", "address for the intercepting proxy")
		uiAddr    = flag.String("ui", "127.0.0.1:8777", "address for the local web UI (loopback only)")
		project   = flag.String("project", "", "project file (default: a temporary file under the data directory)")
		verify    = flag.Bool("verify-upstream", false, "reject invalid upstream TLS certificates")
		upstream  = flag.String("upstream-proxy", "", "optional parent proxy, e.g. http://user:pass@host:3128")
		noOpen    = flag.Bool("no-open", false, "do not print the open-browser hint")
	)
	flag.Parse()

	if !isLoopback(*uiAddr) {
		return fmt.Errorf("the UI must bind to loopback; %q is not a loopback address", *uiAddr)
	}
	dir := dataDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	ca, err := certs.Load(dir)
	if err != nil {
		return fmt.Errorf("certificate authority: %w", err)
	}
	projPath := *project
	if projPath == "" {
		projPath = filepath.Join(dir, "default.plproj")
	}
	st, err := store.Open(projPath)
	if err != nil {
		return err
	}
	defer st.Close()

	// Scope is kept in the project file and shared by every component.
	var scopeMu sync.RWMutex
	var scope store.Scope
	_ = st.Load("scope", &scope)
	getScope := func() store.Scope {
		scopeMu.RLock()
		defer scopeMu.RUnlock()
		return append(store.Scope(nil), scope...)
	}
	setScope := func(s store.Scope) error {
		scopeMu.Lock()
		scope = s
		scopeMu.Unlock()
		return st.Put("scope", s)
	}

	// Sign-in settings are kept in the project file without their secrets,
	// which stay in memory until Probelight exits.
	var signInMu sync.RWMutex
	var signIn session.Config
	_ = st.Load("signIn", &signIn)
	getSignIn := func() session.Config {
		signInMu.RLock()
		defer signInMu.RUnlock()
		return signIn
	}
	setSignIn := func(c session.Config) error {
		signInMu.Lock()
		signIn = c
		signInMu.Unlock()
		return st.Put("signIn", c.Redacted())
	}

	client := sender.New()
	client.Verify = *verify
	client.Upstream = *upstream

	oastSrv := oast.New()
	var oastCfg oast.Config
	if st.Load("oast", &oastCfg) == nil && oastCfg.Enabled {
		if err := oastSrv.Start(oastCfg); err != nil {
			slog.Warn("could not start the out-of-band server", "err", err)
		}
	}

	px := proxy.New(ca, client, st)
	px.Scope = getScope
	var pcfg proxy.Config
	_ = st.Load("proxyConfig", &pcfg)
	_ = px.SetConfig(pcfg)

	engine := scan.NewEngine(client, st, oastSrv)
	engine.Scope = getScope
	engine.SignIn = getSignIn

	// Passive checks run on all proxy traffic.
	px.OnFlow = func(f *store.Flow, rq *httpmsgReq, rs *httpmsgResp) { engine.Record(f, rq, rs) }

	srv := api.New(&api.Server{
		Store: st, Proxy: px, Client: client, Engine: engine, OAST: oastSrv,
		Scope: getScope, SetScope: setScope, SignIn: getSignIn, SetSignIn: setSignIn, Token: newToken(),
	})

	if err := px.Listen(*proxyAddr); err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	defer px.Close()

	ln, err := net.Listen("tcp", *uiAddr)
	if err != nil {
		return fmt.Errorf("UI: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	url := fmt.Sprintf("http://%s/?token=%s", ln.Addr().String(), srv.Token)
	fmt.Printf("Probelight\n  Project : %s\n  Proxy   : http://%s  (CA at http://%s/ca.crt)\n  Console : %s\n",
		projPath, px.Addr(), proxy.CertHost, url)
	if !*noOpen {
		fmt.Println("\nOpen the Console URL in your browser. Set the browser's HTTP/HTTPS proxy to the Proxy address,")
		fmt.Println("then visit http://" + proxy.CertHost + "/ to install the CA certificate. Only scanned-in-scope hosts are attacked.")
		tryOpen(url)
	}
	return srv.Serve(ctx, ln)
}

func newToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func tryOpen(url string) {
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "windows":
		cmd, args = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	case "darwin":
		cmd, args = "open", []string{url}
	default:
		cmd, args = "xdg-open", []string{url}
	}
	_ = execSilent(cmd, args...)
}
