package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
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

// portsGiven are the ports findFreePort has given out, and when. Between its
// look and the engine's own listening nothing holds a port, and of the tests
// that start side by side two could get the same one: the second engine did not
// start, or its test went through the first one's server.
var portsGiven = struct {
	sync.Mutex
	at map[int]time.Time
}{at: map[int]time.Time{}}

// portGivenFor is longer than an engine takes to start.
const portGivenFor = 30 * time.Second

func findFreePort() (int, error) {
	portsGiven.Lock()
	defer portsGiven.Unlock()
	for port, at := range portsGiven.at {
		if time.Since(at) > portGivenFor {
			delete(portsGiven.at, port)
		}
	}
	for range 100 {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		if _, given := portsGiven.at[port]; !given {
			portsGiven.at[port] = time.Now()
			return port, nil
		}
	}
	return 0, errors.New("every free port offered is taken by an engine that is starting")
}

func waitForPort(ctx context.Context, port int, limit time.Duration) bool {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			c.Close()
			return true
		}
		if !pause(ctx, 80*time.Millisecond) {
			return false
		}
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

// cut shortens a text to n characters, "…" included.
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

// readLimited reads a file that has no business being larger than limit.
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readAtMost(f, limit)
}

// readAtMost reads r to its end; more than limit bytes is an error.
func readAtMost(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil && int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d MB", limit>>20)
	}
	return data, err
}

// shortErr is the last cause of an error, for a table's cell.
func shortErr(s string) string {
	if i := strings.LastIndex(s, ": "); i >= 0 && i < len(s)-2 {
		if tail := s[i+2:]; utf8.RuneCountInString(tail) < 90 {
			return tail
		}
	}
	return cut(s, 90)
}
