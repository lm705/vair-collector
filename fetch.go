package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// Source fetching
// ─────────────────────────────────────────────────────────────────────────────

func tryBase64(text string) (string, bool) {
	compact := strings.ReplaceAll(strings.TrimSpace(text), "\n", "")
	compact = strings.ReplaceAll(compact, "\r", "")
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(compact); err == nil {
			decoded := string(b)
			if containsNodeScheme(decoded) {
				return decoded, true
			}
		}
	}
	return text, false
}

// containsNodeScheme reports whether the text contains any recognised proxy URL
// scheme (used to detect a base64-encoded subscription body).
func containsNodeScheme(s string) bool {
	for _, sc := range nodeSchemes {
		if strings.Contains(s, sc) {
			return true
		}
	}
	return false
}

// sourceFetchUserAgent is sent on every source fetch. Some hosts (e.g.
// mifa.world) reject Go's default "Go-http-client" User-Agent with HTTP 403 as
// an anti-bot measure and only answer a "real" client. A named UA passes that;
// being unknown to subscription panels it also gets the plain URI / base64 list
// as a rule. A panel that answers with a Clash YAML anyway is read too
// (clash.go). We don't impersonate a browser or another product. (Mirrors
// Vair's subFetchUserAgent.)
const sourceFetchUserAgent = "Vair-Collector/1.0"

// isLocalSource reports whether a source is a local file path rather than an
// http(s) URL. Anything without an http/https scheme (a Windows path, a UNC
// path, a POSIX path, or a file:// URL) is treated as local.
func isLocalSource(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://")
}

// localSourcePath normalises a local source string to a filesystem path,
// stripping a leading file:// (and the extra slash before a Windows drive).
func localSourcePath(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "file://") {
		s = s[len("file://"):]
		s = strings.TrimPrefix(s, "/") // file:///C:/... -> C:/...
	}
	return s
}

func fetchSource(srcURL string) (lines []string, isB64 bool, fetchErr string) {
	// Local file source: read it fresh from disk each fetch, so "Apply & Reload"
	// (or the next Auto Run) always reflects the current file contents.
	if isLocalSource(srcURL) {
		body, err := os.ReadFile(localSourcePath(srcURL))
		if err != nil {
			return nil, false, err.Error()
		}
		lines, isB64 = extractConfigLines(string(body), srcURL)
		return
	}

	client := &http.Client{Timeout: 20 * time.Second}
	req, err := http.NewRequest(http.MethodGet, srcURL, nil)
	if err != nil {
		return nil, false, err.Error()
	}
	req.Header.Set("User-Agent", sourceFetchUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, err.Error()
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, false, fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, false, err.Error()
	}
	lines, isB64 = extractConfigLines(string(body), srcURL)
	return
}

// extractConfigLines decodes a base64 subscription body if needed, then returns
// every recognised proxy-node line it contains. A Clash / mihomo document (a
// YAML "proxies:" list, no link on any line) is turned into links first; src
// labels the console note about what it skipped.
func extractConfigLines(raw, src string) (lines []string, isB64 bool) {
	text := strings.TrimSpace(raw)
	decoded, wasB64 := tryBase64(text)
	if wasB64 {
		text = decoded
		isB64 = true
	}
	if links, note, ok := clashConfigsInText(text); ok {
		if note != "" {
			fmt.Printf("ℹ  Clash subscription %s: %s\n", src, note)
		}
		return links, isB64
	}
	scanner := bufio.NewScanner(strings.NewReader(text))
	// Long base64 vmess:// lines can exceed bufio.Scanner's default 64 KB token
	// cap; raise it so those configs aren't silently dropped.
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if looksLikeNodeURL(line) {
			lines = append(lines, line)
		}
	}
	return
}

func fetchAll() {
	if !atomic.CompareAndSwapInt32(&app.fetchRunning, 0, 1) {
		return
	}
	defer atomic.StoreInt32(&app.fetchRunning, 0)

	// Refresh the CIDR whitelist before each collection cycle
	if geo != nil {
		geo.RefreshCIDRWhitelist()
	}

	// Sources marked Disabled are skipped — as if the line
	// were commented out: not fetched, not tested.
	srcDefs := make([]SourceDef, 0, len(getSources()))
	for _, d := range getSources() {
		if !d.Disabled {
			srcDefs = append(srcDefs, d)
		}
	}

	app.startedAt = time.Now()
	app.broadcast(SSEEvent{Type: "fetch_start", Payload: len(srcDefs)})

	srcEntries := make([]*SourceEntry, len(srcDefs))
	for i, def := range srcDefs {
		repo, file := extractSourceMeta(def.URL)
		srcEntries[i] = &SourceEntry{
			Index:  i,
			URL:    def.URL,
			Repo:   repo,
			File:   file,
			Group:  def.Group,
			Status: SrcPending,
		}
	}
	app.mu.Lock()
	app.sources = srcEntries
	app.entries = nil
	app.mu.Unlock()
	app.broadcast(SSEEvent{Type: "sources_init", Payload: srcEntries})

	type fetchResult struct {
		idx   int
		lines []string
		isB64 bool
		err   string
	}

	sem := make(chan struct{}, fetchConcurrency)
	resCh := make(chan fetchResult, len(srcDefs))
	var wg sync.WaitGroup

	for i, se := range srcEntries {
		se.Status = SrcFetching
		app.broadcast(SSEEvent{Type: "source_update", Payload: se})
		wg.Add(1)
		go func(idx int, entry *SourceEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			lines, isB64, errStr := fetchSource(entry.URL)
			resCh <- fetchResult{idx: idx, lines: lines, isB64: isB64, err: errStr}
		}(i, se)
	}
	go func() { wg.Wait(); close(resCh) }()

	enabled := enabledProtocolsSet() // which protocols to load + test
	// Without sing-box Hysteria2 / TUIC / AnyTLS can't be tested, so don't load
	// them either — the stored preference still lists them for when it's added.
	if currentSingboxBin() == "" {
		delete(enabled, "hysteria2")
		delete(enabled, "tuic")
		delete(enabled, "anytls")
	}
	seen := make(map[string]struct{})
	var allEntries []*ConfigEntry
	entryIdx := 0

	for r := range resCh {
		se := srcEntries[r.idx]
		se.IsB64 = r.isB64
		if r.err != "" {
			se.Status = SrcFailed
			se.ErrMsg = r.err
		} else if len(r.lines) == 0 {
			se.Status = SrcEmpty
		} else {
			se.Status = SrcOK
			// Fetched = the unique configs actually added from this source (after
			// the protocol filter + global dedup), so the counter matches
			// Alive+Dead+pending instead of counting duplicates from other sources.
			added := 0
			for _, raw := range r.lines {
				node, parseErr := parseNode(raw)

				// Protocol filter: skip configs whose protocol the user didn't
				// enable in Auto Run (for unparseable lines, judge by URL scheme).
				proto := schemeProtocol(raw)
				if parseErr == nil {
					proto = string(node.Kind)
				}
				if !enabled[proto] {
					continue
				}

				// Canonical dedup: two URLs that connect to the same server with
				// the same credentials/transport collapse to one key regardless of
				// parameter order, cosmetic params or the #name.
				var key string
				if parseErr == nil {
					key = canonicalKeyNode(node)
				} else {
					key = canonicalKey(raw)
				}
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}

				ce := &ConfigEntry{
					mu:         new(sync.Mutex),
					Index:      entryIdx,
					Raw:        raw,
					Protocol:   proto,
					SrcIdx:     r.idx,
					SrcRepo:    se.Repo,
					SrcGroup:   se.Group,
					Status:     PingPending,
					Delay:      -1,
					SpeedDelay: -1,
				}
				if parseErr == nil {
					ce.Name = node.Name
					ce.Host = node.Host
					ce.Port = node.Port
					ce.Network = node.Network
					ce.Security = node.Security
				} else {
					ce.Name = truncate(raw, 40)
					ce.Status = PingFailed
					ce.PingErr = "parse error"
				}
				allEntries = append(allEntries, ce)
				entryIdx++
				added++
			}
			se.Fetched = added
		}
		app.broadcast(SSEEvent{Type: "source_update", Payload: se})
	}

	app.mu.Lock()
	app.entries = allEntries
	app.mu.Unlock()

	snaps := make([]ConfigEntry, len(allEntries))
	for i, e := range allEntries {
		snaps[i] = e.snap()
	}
	app.broadcast(SSEEvent{Type: "fetch_done", Payload: map[string]interface{}{
		"total":   len(allEntries),
		"entries": snaps,
		"elapsed": time.Since(app.startedAt).Milliseconds(),
	}})
}

func urlDecode(s string) string {
	if d, err := url.QueryUnescape(s); err == nil {
		return d
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}
