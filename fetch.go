package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"sync"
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

// maxSourceBytes is the largest source read: about half a million links.
const maxSourceBytes = 128 << 20

func fetchSource(ctx context.Context, srcURL string) (lines []string, isB64 bool, err error) {
	// Local file source: read it fresh from disk each fetch, so "Apply & Reload"
	// (or the next Auto Run) always reflects the current file contents.
	var body []byte
	if isLocalSource(srcURL) {
		body, err = readLimited(localSourcePath(srcURL), maxSourceBytes)
	} else {
		body, err = download(ctx, srcURL)
	}
	if err != nil {
		return nil, false, err
	}
	lines, isB64 = extractConfigLines(string(body), srcURL)
	return lines, isB64, nil
}

func download(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", sourceFetchUserAgent)
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return readAtMost(resp.Body, maxSourceBytes)
}

// extractConfigLines decodes a base64 subscription body if needed, then returns
// every recognised proxy-node line it contains. A Clash / mihomo document (a
// YAML "proxies:" list, no link on any line) is turned into links first; src
// labels the console note about what it skipped.
func extractConfigLines(raw, src string) (lines []string, isB64 bool) {
	// A byte order mark in front (Notepad's files) is no space to TrimSpace: it
	// hid the first link of a list, and the whole of a base64 one.
	text := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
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
			lines = append(lines, splitConfigURLs(line)...)
		}
	}
	return
}

// fetchAll replaces the list with what the sources have now.
func fetchAll(ctx context.Context) {
	// Refresh the CIDR whitelist before each collection cycle
	if geo != nil {
		geo.RefreshCIDRWhitelist(ctx)
	}

	// Sources marked Disabled are skipped — as if the line
	// were commented out: not fetched, not tested.
	srcDefs := make([]SourceDef, 0, len(getSources()))
	for _, d := range getSources() {
		if !d.Disabled {
			srcDefs = append(srcDefs, d)
		}
	}

	start := time.Now()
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
			Status: SrcFetching,
		}
	}
	app.mu.Lock()
	app.sources = append([]*SourceEntry(nil), srcEntries...)
	app.entries = nil
	app.mu.Unlock()
	app.broadcast(SSEEvent{Type: "sources_init", Payload: srcEntries})
	// changed puts a new state of a source in the place of the old one.
	changed := func(se SourceEntry) {
		app.mu.Lock()
		app.sources[se.Index] = &se
		app.mu.Unlock()
		app.broadcast(SSEEvent{Type: "source_update", Payload: se})
	}

	type fetchResult struct {
		idx   int
		lines []string
		isB64 bool
		err   error
	}

	sem := make(chan struct{}, fetchConcurrency)
	resCh := make(chan fetchResult, len(srcDefs))
	var wg sync.WaitGroup

	for i, se := range srcEntries {
		wg.Add(1)
		go func(idx int, entry *SourceEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			lines, isB64, err := fetchSource(ctx, entry.URL)
			resCh <- fetchResult{idx: idx, lines: lines, isB64: isB64, err: err}
		}(i, se)
	}
	go func() { wg.Wait(); close(resCh) }()

	enabled := enabledProtocolsSet() // which protocols to load + test
	// Without sing-box Hysteria / Hysteria2 / TUIC / AnyTLS can't be tested, so don't load
	// them either — the stored preference still lists them for when it's added.
	if currentSingboxBin() == "" {
		delete(enabled, "hysteria2")
		delete(enabled, "tuic")
		delete(enabled, "anytls")
		delete(enabled, "hysteria")
	}
	seen := make(map[string]struct{})
	var allEntries []*ConfigEntry
	entryIdx := 0

	for r := range resCh {
		se := *srcEntries[r.idx]
		se.IsB64 = r.isB64
		if r.err != nil {
			se.Status = SrcFailed
			se.ErrMsg = r.err.Error()
			if ctx.Err() != nil {
				se.ErrMsg = "stopped"
			}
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
					ce.Name = cut(raw, 40)
					ce.Status = PingFailed
					ce.PingErr = "parse error"
				}
				allEntries = append(allEntries, ce)
				entryIdx++
				added++
			}
			se.Fetched = added
		}
		changed(se)
	}

	app.mu.Lock()
	app.entries = allEntries
	app.mu.Unlock()

	app.broadcast(SSEEvent{Type: "fetch_done", Payload: map[string]interface{}{
		"total":   len(allEntries),
		"entries": snaps(allEntries),
		"elapsed": time.Since(start).Milliseconds(),
	}})
}
