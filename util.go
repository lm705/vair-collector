package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// Helper functions
// ─────────────────────────────────────────────────────────────────────────────

func extractSourceMeta(rawURL string) (repo, file string) {
	// Local file source: label it by its filename (both columns) rather than a
	// generic "local file", so Stage 1/2 show the actual file.
	if isLocalSource(rawURL) {
		name := localSourcePath(rawURL)
		if i := strings.LastIndexAny(name, `/\`); i >= 0 {
			name = name[i+1:]
		}
		file = name
		if dot := strings.LastIndex(name, "."); dot > 0 {
			file = name[:dot]
		}
		return name, file
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL, ""
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	host := u.Hostname()
	// githack mirrors the raw.githubusercontent path layout (owner/repo/branch/…),
	// so treat it like GitHub to show "owner/repo" instead of the bare host.
	if strings.Contains(host, "github") || strings.Contains(host, "githack") {
		if len(parts) >= 2 {
			repo = parts[0] + "/" + parts[1]
		}
	} else {
		repo = host
	}
	if len(parts) > 0 {
		last := parts[len(parts)-1]
		if dot := strings.LastIndex(last, "."); dot > 0 {
			file = last[:dot]
		} else {
			file = last
		}
		if file == "" {
			file = "—"
		}
	}
	return
}

func findFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port, nil
}

func waitForPort(port int, deadline time.Time) bool {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			c.Close()
			return true
		}
		time.Sleep(80 * time.Millisecond)
	}
	return false
}

func makeTransport(httpPort int) *http.Transport {
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", httpPort))
	return &http.Transport{
		Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: false, ForceAttemptHTTP2: false,
		MaxIdleConnsPerHost: 4, TLSHandshakeTimeout: currentWarmupTimeout(),
		DialContext: (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
	}
}

// writeTempJSON writes data to a new temp file named after pattern (as for
// os.CreateTemp) and returns its path.
func writeTempJSON(data interface{}, pattern string) (string, error) {
	tmp, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", err
	}
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err = enc.Encode(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	tmp.Close()
	return tmp.Name(), nil
}

func shortErr(s string) string {
	if idx := strings.LastIndex(s, ": "); idx >= 0 && idx < len(s)-2 {
		if tail := s[idx+2:]; len(tail) < 90 {
			return tail
		}
	}
	if len(s) > 90 {
		return s[:90]
	}
	return s
}
