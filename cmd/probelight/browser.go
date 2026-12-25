package main

import (
	"errors"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// chromium is an installed Chromium-family browser.
type chromium struct{ name, path string }

func findChromium() *chromium {
	var try []chromium
	switch runtime.GOOS {
	case "windows":
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
			d := os.Getenv(env)
			if d == "" {
				continue
			}
			try = append(try,
				chromium{"Google Chrome", filepath.Join(d, `Google\Chrome\Application\chrome.exe`)},
				chromium{"Microsoft Edge", filepath.Join(d, `Microsoft\Edge\Application\msedge.exe`)},
				chromium{"Brave", filepath.Join(d, `BraveSoftware\Brave-Browser\Application\brave.exe`)})
		}
	case "darwin":
		try = []chromium{
			{"Google Chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"},
			{"Microsoft Edge", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"},
			{"Chromium", "/Applications/Chromium.app/Contents/MacOS/Chromium"},
		}
	default:
		for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"} {
			if p, err := exec.LookPath(n); err == nil {
				try = append(try, chromium{n, p})
			}
		}
	}
	if p := os.Getenv("PROBELIGHT_BROWSER"); p != "" {
		try = append([]chromium{{filepath.Base(p), p}}, try...)
	}
	for _, c := range try {
		if st, err := os.Stat(c.path); err == nil && !st.IsDir() {
			return &c
		}
	}
	return nil
}

// quietFeatures are parts of Chromium that call their vendor without being asked
// to. The proxy leaves out what still gets through.
var quietFeatures = []string{
	"OptimizationHints", "OptimizationHintsFetching", "OptimizationGuideModelDownloading", "OptimizationTargetPrediction",
	"OptimizationGuideOnDeviceModel", "AutofillServerCommunication", "InterestFeedContentSuggestions",
	"CertificateTransparencyComponentUpdater", "MediaRouter", "DialMediaRouteProvider", "Translate",
}

// testBrowserArgs start a browser with its own profile that sends everything,
// including loopback addresses, through the proxy. It accepts certificates from
// this installation's CA by its key, so nothing is added to the system's trust
// store and other certificate errors still show.
func testBrowserArgs(profile, proxyAddr, spki, open string) []string {
	host, port, _ := net.SplitHostPort(proxyAddr)
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return []string{
		"--user-data-dir=" + profile,
		"--proxy-server=http://" + net.JoinHostPort(host, port),
		"--proxy-bypass-list=<-loopback>",
		"--ignore-certificate-errors-spki-list=" + spki,
		"--no-first-run", "--no-default-browser-check", "--disable-quic", "--disable-sync",
		"--disable-background-networking", "--disable-component-update", "--disable-domain-reliability",
		"--disable-default-apps", "--disable-client-side-phishing-detection",
		"--disable-features=" + strings.Join(quietFeatures, ","),
		"--test-type", // hides the banner about the certificate flag
		"--new-window", open,
	}
}

func startTestBrowser(b *chromium, profile, proxyAddr, spki, open string) error {
	if open == "" {
		open = "about:blank"
	} else if u, err := url.Parse(open); err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return errors.New("enter a full address that starts with http:// or https://")
	}
	return start(b.path, testBrowserArgs(profile, proxyAddr, spki, open)...)
}

// openConsole shows the console in a window of its own when a Chromium browser
// is installed, and otherwise in the default browser.
func openConsole(b *chromium, url string, tab bool) {
	if b != nil && !tab && start(b.path, "--app="+url, "--window-size=1500,940") == nil {
		return
	}
	switch runtime.GOOS {
	case "windows":
		_ = start("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		_ = start("open", url)
	default:
		_ = start("xdg-open", url)
	}
}

func start(name string, args ...string) error {
	c := exec.Command(name, args...)
	if err := c.Start(); err != nil {
		return err
	}
	go func() { _ = c.Wait() }()
	return nil
}
