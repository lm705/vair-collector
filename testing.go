package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// measurePing / measureSpeed — synchronized with Vair (vair/core/testing.go).
// Timings/timeouts/URLs come from settings (settings.go); ctx ends a test at once.
// ─────────────────────────────────────────────────────────────────────────────

// testFileError is a speed test that ended because the test file's server
// answered with an HTTP error. The answer came back through the tunnel, so the
// configuration works — what failed is the file: the row says "no speed"
// (skipped) rather than "failed". A 429 is also what measureSpeed falls back to
// the second URL on.
type testFileError struct{ code int }

func (e testFileError) Error() string { return fmt.Sprintf("HTTP %d", e.code) }

// testFileStatus returns the HTTP status a test file refused with, 0 if err is
// not such a refusal.
func testFileStatus(err error) int {
	var tf testFileError
	if errors.As(err, &tf) {
		return tf.code
	}
	return 0
}

// bytesPerMB is the megabyte of "MB/s": 10^6 bytes, as in Vair (the figures
// used to be mebibytes, 4.6% below what the column claimed).
const bytesPerMB = 1e6

// round2 trims a MB/s value to the 2 decimals the UI shows.
func round2(f float64) float64 { return math.Round(f*100) / 100 }

// pingTestBudget and speedTestBudget are how long one configuration's test may
// take with the current settings — the engine's lifetime is built from them:
// the engine start, the warm-up, the timed rounds and, for speed, the download
// window, plus slack for sing-box's slower start.
func pingTestBudget() time.Duration {
	return startupTimeout + currentWarmupTimeout() + currentPingTimeout()*time.Duration(pingRounds) + 8*time.Second
}

func speedTestBudget() time.Duration {
	return startupTimeout + currentWarmupTimeout() + currentPingTimeout()*time.Duration(pingRounds) + currentSpeedDuration() + 15*time.Second
}

// stayPut keeps a client from following a redirect: the answer itself is the
// round trip.
func stayPut(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// measurePing does a warm-up request, then pingRounds measurements and returns
// the best (minimum) round-trip in ms, never less than 1.
func measurePing(ctx context.Context, tr *http.Transport) (int64, error) {
	url, client := currentPingURL(), &http.Client{Transport: tr, CheckRedirect: stayPut}
	ask := func(limit time.Duration) (int64, error) {
		ctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			return 0, fmt.Errorf("ping URL: %w", err)
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		ms := time.Since(start).Milliseconds()
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20)) // read out so that the connection serves the next round
		resp.Body.Close()
		return max(ms, 1), pingAnswerRefused(resp.StatusCode)
	}
	if _, err := ask(currentWarmupTimeout()); err != nil {
		return -1, fmt.Errorf("warmup: %w", err)
	}
	best, last := int64(-1), error(nil)
	for range pingRounds {
		ms, err := ask(currentPingTimeout())
		switch {
		case ctx.Err() != nil:
			return -1, ctx.Err()
		case err == nil:
			if best < 0 || ms < best {
				best = ms
			}
		case best > 0:
			return best, nil // measured already: the rounds left would only be waited out
		default:
			last = err
		}
	}
	if best < 0 {
		return -1, last
	}
	return best, nil
}

// pingAnswerRefused says why an answer to the ping does not count, nil when it
// does (after Vair). A plain-http request the engine could not carry is
// answered by the engine itself — xray with 503, sing-box with 502, on the local
// proxy port, in a millisecond — so with an http:// ping address a config whose
// server never answered showed alive with the fastest ping. (An https address
// goes through CONNECT, which the engines accept before they dial, so a dead
// server fails the handshake there instead.) A 5xx is not a round trip.
func pingAnswerRefused(code int) error {
	if code >= 500 {
		return fmt.Errorf("the tunnel did not carry the request (HTTP %d)", code)
	}
	return nil
}

// minSpeedBytes is the floor for a "real" measurement. Some configs return
// 200 OK with a few KB before closing; dividing those KB by near-zero time gives
// fantasy Mbps. We require at least this many bytes to consider the measurement
// valid.
const minSpeedBytes int64 = 256 * 1024

// withCacheBuster appends a unique query param so a cache along the path
// (CDN/proxy/ISP) can't answer with a short/cached body — the test must
// measure a real transfer.
func withCacheBuster(u string) string {
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	return u + sep + "vcb=" + strconv.FormatInt(time.Now().UnixNano(), 10)
}

// measureSpeed downloads the test file and returns MB/s, telling live what it
// is so far. The second URL is tried once, ONLY on HTTP 429 from the first: a
// failed connection and a slow answer are about the configuration, not the file.
func measureSpeed(ctx context.Context, tr *http.Transport, live func(float64)) (float64, error) {
	first := currentSpeedURL()
	mbps, err := timedDownload(ctx, tr, first, live)
	if testFileStatus(err) != http.StatusTooManyRequests {
		return mbps, err
	}
	second := currentSpeedFallbackURL()
	if second == "" || second == first {
		return mbps, err
	}
	return timedDownload(ctx, tr, second, live)
}

// timedDownload reads one file for the length the settings give and returns
// MB/s. It ends with ctx, or five seconds after its time at the latest.
func timedDownload(ctx context.Context, tr *http.Transport, url string, live func(float64)) (float64, error) {
	window := currentSpeedDuration()
	limited, cancel := context.WithTimeout(ctx, window+5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(limited, "GET", withCacheBuster(url), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", speedUserAgent)
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return 0, fmt.Errorf("connect: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, testFileError{resp.StatusCode}
	}
	buf := make([]byte, 64*1024)
	var total int64
	start := time.Now()
	rate := func(now time.Time) float64 {
		// A burst over a fast local hop can end within a millisecond.
		return round2(float64(total) / max(now.Sub(start).Seconds(), 0.001) / bytesPerMB)
	}
	for told := start; time.Since(start) < window; {
		n, err := resp.Body.Read(buf)
		total += int64(n)
		if now := time.Now(); live != nil && total > 0 && now.Sub(told) >= 400*time.Millisecond {
			live(rate(now))
			told = now
		}
		if err != nil {
			break
		}
	}
	mbps := rate(time.Now())
	switch {
	case ctx.Err() != nil:
		return 0, ctx.Err()
	case total == 0:
		return 0, errors.New("no data received")
	case total < minSpeedBytes:
		return 0, fmt.Errorf("tiny response (%d B) — proxy relay closed early", total)
	}
	return mbps, nil
}

// checkExitIP determines the real exit IP through the engine's transport.
// Queries an external service and returns the IP string or "".
func checkExitIP(ctx context.Context, tr *http.Transport) string {
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	// Try several services (one success is enough)
	urls := []string{
		"https://api.ipify.org",
		"https://ifconfig.me/ip",
		"https://icanhazip.com",
		"https://checkip.amazonaws.com",
	}
	for _, u := range urls {
		if ctx.Err() != nil {
			return ""
		}
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		ip := strings.TrimSpace(string(body))
		if net.ParseIP(ip) != nil {
			return ip
		}
	}
	return ""
}

func cleanPingErr(e error) string {
	if e == nil {
		return "timeout"
	}
	s := e.Error()
	if strings.Contains(s, "context deadline") || strings.Contains(s, "timeout") {
		return "timeout"
	}
	return shortErr(s)
}

// ─────────────────────────────────────────────────────────────────────────────
// Stage 1: Ping
// ─────────────────────────────────────────────────────────────────────────────

// testPanicked logs a test that stopped on a fault in the program rather than
// in the configuration.
func testPanicked(entry *ConfigEntry, what string, r interface{}) {
	fmt.Printf("⚠  %s %s: the test stopped on an internal error: %v\n", what, entry.Name, r)
}

func runPingForEntry(ctx context.Context, entry *ConfigEntry) {
	failed := func(why string) {
		entry.change(func(e *ConfigEntry) { e.Status, e.Delay, e.PingErr = PingFailed, -1, why })
	}
	// A fault inside one test ends that test, not the program: these run on
	// their own goroutines, where an unrecovered panic takes the whole process.
	defer func() {
		if r := recover(); r != nil {
			testPanicked(entry, "ping", r)
			failed("internal error")
		}
	}()
	entry.change(func(e *ConfigEntry) { e.Status = PingTesting })
	n, err := parseNode(entry.Raw)
	if err != nil {
		failed(err.Error())
		return
	}
	if reason := nodeUnsupportedReason(n); reason != "" {
		failed(reason)
		return
	}
	err = withEngine(ctx, n, pingTestBudget(), func(ctx context.Context, tr *http.Transport) error {
		delay, err := measurePing(ctx, tr)
		if err != nil {
			return pingError{err}
		}
		entry.change(func(e *ConfigEntry) { e.Status, e.Delay, e.PingErr = PingOK, delay, "" })
		// The engine still runs: the exit address, while it does.
		if ip := checkExitIP(ctx, tr); ip != "" {
			entry.change(func(e *ConfigEntry) { e.ExitIP = ip })
		}
		return nil
	})
	switch {
	case err == nil:
	case ctx.Err() != nil: // stopped: not tested, rather than failed
		entry.change(func(e *ConfigEntry) { e.Status, e.Delay, e.PingErr = PingPending, -1, "" })
	default:
		failed(testErrText(err))
	}
}

// pingError is a test that got as far as the server; any other error of
// withEngine is about the engine.
type pingError struct{ error }

func (e pingError) Unwrap() error { return e.error }

func testErrText(err error) string {
	var p pingError
	if errors.As(err, &p) {
		return cleanPingErr(p.error)
	}
	return shortErr(err.Error())
}

// runPingAll pings the whole list; the configs that could not be read are left
// out and not counted.
func runPingAll(ctx context.Context) {
	all, _ := app.results()
	var testable []*ConfigEntry
	for _, e := range all {
		e.mu.Lock()
		if e.PingErr != "parse error" {
			// The last run's results: this one may not find them out.
			e.Status, e.Delay, e.PingErr, e.ExitIP = PingPending, -1, "", ""
			testable = append(testable, e)
		}
		e.mu.Unlock()
	}
	unread := len(all) - len(testable)
	app.broadcast(SSEEvent{Type: "ping_reset"})
	app.broadcast(SSEEvent{Type: "ping_start", Payload: map[string]interface{}{
		"testable": len(testable), "parse_failed": unread, "total": len(all),
	}})

	var done, alive atomic.Int64
	start := time.Now()
	counts := func() map[string]interface{} {
		return map[string]interface{}{
			"done": done.Load(), "total": len(testable), "alive": alive.Load(),
			"elapsed": time.Since(start).Milliseconds(),
		}
	}
	forEach(ctx, testable, currentPingConcurrency(), func(e *ConfigEntry) {
		runPingForEntry(ctx, e)
		switch e.snap().Status {
		case PingOK:
			alive.Add(1)
			done.Add(1)
		case PingFailed:
			done.Add(1)
		}
		app.broadcast(SSEEvent{Type: "ping_progress", Payload: counts()})
	})

	end := counts()
	end["testable"], end["parse_failed"], end["stopped"] = len(testable), unread, ctx.Err() != nil
	app.broadcast(SSEEvent{Type: "ping_done", Payload: end})
}

// ─────────────────────────────────────────────────────────────────────────────
// Stage 2: Speed (re-ping + speed measurement in one xray session)
// ─────────────────────────────────────────────────────────────────────────────

func runSpeedForEntry(ctx context.Context, entry *ConfigEntry) {
	end := func(st SpeedStatus, why string) {
		entry.change(func(e *ConfigEntry) { e.SpeedStatus, e.SpeedMBps, e.SpeedLive, e.SpeedErr = st, 0, 0, why })
	}
	defer func() { // see runPingForEntry
		if r := recover(); r != nil {
			testPanicked(entry, "speed", r)
			end(SpeedFailed, "internal error")
		}
	}()
	entry.change(func(e *ConfigEntry) { e.SpeedStatus = SpeedReping })
	n, err := parseNode(entry.Raw)
	if err != nil {
		end(SpeedFailed, "parse error")
		return
	}
	if reason := nodeUnsupportedReason(n); reason != "" {
		end(SpeedFailed, reason)
		return
	}
	err = withEngine(ctx, n, speedTestBudget(), func(ctx context.Context, tr *http.Transport) error {
		// Re-ping (warms up the tunnel AND gives a fresh delay)
		delay, err := measurePing(ctx, tr)
		if err != nil {
			return pingError{err}
		}
		entry.change(func(e *ConfigEntry) { e.SpeedStatus, e.SpeedDelay = SpeedTesting, delay })
		mbps, err := measureSpeed(ctx, tr, func(live float64) {
			entry.change(func(e *ConfigEntry) { e.SpeedLive = live })
		})
		if err != nil {
			return err
		}
		entry.change(func(e *ConfigEntry) { e.SpeedStatus, e.SpeedMBps, e.SpeedLive, e.SpeedErr = SpeedOK, mbps, 0, "" })
		return nil
	})
	var ping pingError
	switch {
	case err == nil:
	case ctx.Err() != nil:
		end(SpeedSkipped, "stopped")
	case errors.As(err, &ping):
		end(SpeedSkipped, "ping: "+testErrText(err))
	case testFileStatus(err) != 0:
		// The configuration answered; the test file's server refused.
		end(SpeedSkipped, "test file: "+err.Error())
	default:
		end(SpeedFailed, shortErr(err.Error()))
	}
}

// runSpeedAll measures the configs that answered the last ping, the quickest
// first.
func runSpeedAll(ctx context.Context) {
	all, _ := app.results()
	type candidate struct {
		e     *ConfigEntry
		delay int64
	}
	var picked []candidate
	for _, e := range all {
		if s := e.snap(); s.Status == PingOK {
			picked = append(picked, candidate{e, s.Delay})
		}
	}
	sort.SliceStable(picked, func(i, j int) bool { return picked[i].delay < picked[j].delay })
	list := make([]*ConfigEntry, len(picked))
	for i, c := range picked {
		list[i] = c.e
		c.e.change(func(e *ConfigEntry) {
			e.SpeedStatus, e.SpeedDelay, e.SpeedMBps, e.SpeedLive, e.SpeedErr = SpeedPending, -1, 0, 0, ""
		})
	}
	app.broadcast(SSEEvent{Type: "speed_start", Payload: map[string]interface{}{"total": len(list)}})

	var done, ok atomic.Int64
	start := time.Now()
	counts := func() map[string]interface{} {
		return map[string]interface{}{
			"done": done.Load(), "total": len(list), "ok": ok.Load(),
			"elapsed": time.Since(start).Milliseconds(),
		}
	}
	forEach(ctx, list, currentSpeedConcurrency(), func(e *ConfigEntry) {
		runSpeedForEntry(ctx, e)
		if s := e.snap(); s.SpeedErr != "stopped" {
			done.Add(1)
			if s.SpeedStatus == SpeedOK {
				ok.Add(1)
			}
		}
		app.broadcast(SSEEvent{Type: "speed_progress", Payload: counts()})
	})
	for _, e := range list {
		if e.snap().SpeedStatus == SpeedPending { // not begun
			e.change(func(e *ConfigEntry) { e.SpeedStatus, e.SpeedErr = SpeedSkipped, "stopped" })
		}
	}
	end := counts()
	end["stopped"] = ctx.Err() != nil
	app.broadcast(SSEEvent{Type: "speed_done", Payload: end})
}
