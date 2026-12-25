package proxy

import (
	"strings"

	"github.com/rajasentinal-dot/probelight/internal/httpmsg"
	"github.com/rajasentinal-dot/probelight/internal/sender"
)

// serviceHosts serve browsers and not web pages: updates, field trials, safe
// browsing, models. A leading dot covers the subdomains.
var serviceHosts = []string{
	// Chrome and other Chromium builds
	"update.googleapis.com", "clientservices.googleapis.com", "optimizationguide-pa.googleapis.com",
	"content-autofill.googleapis.com", "safebrowsing.googleapis.com", "safebrowsingohttpgateway.googleapis.com",
	"passwordsleakcheck-pa.googleapis.com", "sb-ssl.google.com", "clients1.google.com", "clients2.google.com",
	"clients4.google.com", "android.clients.google.com", "mtalk.google.com", ".gvt1.com",
	// Edge
	"edge.microsoft.com", "config.edge.skype.com", "msedge.api.cdp.microsoft.com", "ntp.msn.com",
	".dl.delivery.mp.microsoft.com", ".smartscreen.microsoft.com",
	// Brave
	"variations.brave.com", "go-updater.brave.com", "componentupdater.brave.com", "laptop-updates.brave.com",
	"static.brave.com", "static1.brave.com", "redirector.brave.com", "p3a.brave.com",
}

// vendorDomains also serve ordinary pages, so there a request counts as the
// browser's own only when its headers say so.
var vendorDomains = []string{".google.com", ".googleapis.com", ".gstatic.com", ".microsoft.com", ".bing.com", ".msn.com", ".brave.com"}

func hostIn(host string, list []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range list {
		if host == strings.TrimPrefix(h, ".") || h[0] == '.' && strings.HasSuffix(host, h) {
			return true
		}
	}
	return false
}

// browserBackground reports whether the browser made this request for itself,
// and not for a page the tester opened.
func browserBackground(t sender.Target, r *httpmsg.Request) bool {
	if r.Headers.Has("Upgrade") {
		return false
	}
	if hostIn(t.Host, serviceHosts) {
		return true
	}
	if !hostIn(t.Host, vendorDomains) {
		return false
	}
	// A page's own requests name the relation to that page. "none" means that
	// no page asked, which for anything but a navigation is the browser itself.
	site, mode := r.Headers.Get("Sec-Fetch-Site"), r.Headers.Get("Sec-Fetch-Mode")
	if site == "none" && mode != "navigate" {
		return true
	}
	// The new tab page and the warm-up for searches from the address bar.
	if r.Headers.Has("Referer") || r.Headers.Has("Origin") {
		return false
	}
	switch p := r.Path(); strings.ToLower(t.Host) {
	case "www.google.com":
		return p == "/search/warmup.html" || strings.HasPrefix(p, "/async/newtab_")
	case "www.gstatic.com":
		return site == "cross-site" && strings.HasPrefix(p, "/og/")
	}
	return false
}
