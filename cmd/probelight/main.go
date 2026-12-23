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
	"strconv"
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

// version is replaced at release time with -ldflags "-X main.version=...".
var version = "0.2.0-dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "probelight:", err)
		if runtime.GOOS == "windows" && len(os.Args) == 1 {
			// Started by double-click: the window closes with the program, so
			// leave time to read the reason.
			fmt.Fprint(os.Stderr, "\nPress Enter to close.")
			_, _ = fmt.Scanln()
		}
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
		noOpen    = flag.Bool("no-open", false, "do not open the console")
		tab       = flag.Bool("tab", false, "open the console in a tab of the default browser, not in its own window")
		showVer   = flag.Bool("version", false, "print the version and exit")
	)
	flag.Parse()
	if *showVer {
		fmt.Println("probelight", version)
		return nil
	}
	chosen := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { chosen[f.Name] = true })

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

	if err := listenNear(*proxyAddr, chosen["proxy"], px.Listen); err != nil {
		return fmt.Errorf("proxy: %w", err)
	}
	defer px.Close()

	srv.Info = api.Info{Version: version, Project: projPath, Proxy: px.Addr()}
	browser := findChromium()
	if browser != nil {
		srv.Info.Browser = browser.name
		srv.OpenBrowser = func(url string) error {
			return startTestBrowser(browser, filepath.Join(dir, "browser-profile"), px.Addr(), ca.SPKI(), url)
		}
	}

	var ln net.Listener
	err = listenNear(*uiAddr, chosen["ui"], func(a string) (err error) { ln, err = net.Listen("tcp", a); return })
	if err != nil {
		return fmt.Errorf("UI: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	url := fmt.Sprintf("http://%s/?token=%s", ln.Addr().String(), srv.Token)
	fmt.Printf("Probelight %s\n\n  Console  %s\n  Proxy    %s\n  Project  %s\n\nKeep this window open while you work. Press Ctrl+C to quit.\n",
		version, url, px.Addr(), projPath)
	if !*noOpen {
		openConsole(browser, url, *tab)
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

// listenNear tries addr and, unless the user chose it, the ports after it, so
// that a busy default port does not stop the program from starting.
func listenNear(addr string, fixed bool, listen func(string) error) error {
	first := listen(addr)
	host, ps, err := net.SplitHostPort(addr)
	port, perr := strconv.Atoi(ps)
	if first == nil || fixed || err != nil || perr != nil {
		return first
	}
	for i := 1; i <= 20; i++ {
		if listen(net.JoinHostPort(host, strconv.Itoa(port+i))) == nil {
			return nil
		}
	}
	return first
}
