package main

// guard.go — who may talk to the web interface: the page itself, on this
// computer.
//
// The interface has no password, holds a GitHub token and starts programs. So
// it listens on the loopback addresses alone (port.go), and every request has
// to be the collector's own page asking: a site open in the same browser can
// send requests to localhost too, and a site can point its own name at
// 127.0.0.1 (DNS rebinding) to be counted as the same origin.

import (
	"net"
	"net/http"
	"strings"
)

// maxRequestBody is the largest request there is a use for: a GeoIP database.
const maxRequestBody = 130 << 20

// thisComputer reports whether a Host header names this computer: localhost or
// a loopback address, with any port (an SSH tunnel's own is a different one).
func thisComputer(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// fromOwnPage reports whether a request was made by the collector's page, or by
// no page at all (typed into the address bar, sent by a program). A browser
// tells of the page a request comes from in Sec-Fetch-Site, and in Origin with
// everything but a plain GET.
func fromOwnPage(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		return false
	}
	origin := r.Header.Get("Origin")
	return origin == "" || origin == "http://"+r.Host
}

// guarded lets through what the page needs and nothing else.
func guarded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A link to the page from elsewhere opens it, as any link does.
		if !thisComputer(r.Host) || (r.URL.Path != "/" && !fromOwnPage(r)) {
			http.Error(w, "only the collector's own page may ask this", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		// The page is all in one file and asks nobody but the collector.
		// frame-ancestors keeps it out of other sites' frames.
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "+
			"img-src 'self' data:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
		next.ServeHTTP(w, r)
	})
}
