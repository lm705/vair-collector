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
	"sync"
	"sync/atomic"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// measurePing / measureSpeed — synchronized with Vair (vair/testing.go).
// Timings/timeouts/URLs come from settings (settings.go); cancellation via cancel.
// ─────────────────────────────────────────────────────────────────────────────

// errPingCancelled / errSpeedCancelled are returned when the bulk run is cancelled
// (Stop/Reload): runners leave the row as-is instead of marking it failed.
var errPingCancelled = errors.New("ping cancelled")
var errSpeedCancelled = errors.New("speed test cancelled")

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

// measurePing does a warm-up request, then pingRounds measurements and returns
// the best (minimum) round-trip in ms. cancel (nil for single calls)
// lets a test be aborted instantly — it is checked between requests and
// attached to each request's context.
func measurePing(tr *http.Transport, cancel <-chan struct{}) (int64, error) {
	url := currentPingURL()
	pt := currentPingTimeout()
	cancelled := func() bool {
		if cancel == nil {
			return false
		}
		select {
		case <-cancel:
			return true
		default:
			return false
		}
	}
	// reqCtx returns a request whose context is cancelled on timeout OR on
	// cancel being closed. The watcher goroutine exits when the request is done
	// (done closed), so it never leaks.
	reqCtx := func(timeout time.Duration) (*http.Request, context.CancelFunc, chan struct{}) {
		ctx, cf := context.WithTimeout(context.Background(), timeout)
		done := make(chan struct{})
		if cancel != nil {
			go func() {
				select {
				case <-cancel:
					cf()
				case <-done:
				}
			}()
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		return req, cf, done
	}

	// A bad stored URL would make NewRequest return a nil request — a crash in
	// the middle of a bulk run. Say it instead.
	if _, err := http.NewRequest("GET", url, nil); err != nil {
		return -1, fmt.Errorf("ping URL: %w", err)
	}
	if cancelled() {
		return -1, errPingCancelled
	}
	noRedir := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	wc := &http.Client{Transport: tr, CheckRedirect: noRedir}
	wreq, wcf, wdone := reqCtx(currentWarmupTimeout())
	w, err := wc.Do(wreq)
	close(wdone)
	wcf()
	if err != nil {
		if cancelled() {
			return -1, errPingCancelled
		}
		return -1, fmt.Errorf("warmup: %w", err)
	}
	io.Copy(io.Discard, w.Body)
	w.Body.Close()
	if err := pingAnswerRefused(w.StatusCode); err != nil {
		return -1, fmt.Errorf("warmup: %w", err)
	}

	mc := &http.Client{Transport: tr, CheckRedirect: noRedir}
	var best int64 = -1
	var lastErr error
	for i := 0; i < pingRounds; i++ {
		if cancelled() {
			return -1, errPingCancelled
		}
		start := time.Now()
		mreq, mcf, mdone := reqCtx(pt)
		resp, e := mc.Do(mreq)
		if e != nil {
			close(mdone)
			mcf()
			if cancelled() {
				return -1, errPingCancelled
			}
			lastErr = e
			if best > 0 {
				break
			}
			continue
		}
		ms := time.Since(start).Milliseconds()
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		close(mdone)
		mcf()
		if e := pingAnswerRefused(resp.StatusCode); e != nil {
			lastErr = e
			if best > 0 {
				break
			}
			continue
		}
		if best < 0 || ms < best {
			best = ms
		}
	}
	if best < 0 {
		if lastErr != nil {
			return -1, lastErr
		}
		return -1, fmt.Errorf("all measurements failed")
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

// measureSpeed runs one speed test with an optional fallback to a second
// URL ONLY on HTTP 429 from the primary. Each attempt is its own
// time-bounded request, so the fallback can't drag out the test.
func measureSpeed(tr *http.Transport, onProgress func(float64), cancel <-chan struct{}) (float64, error) {
	primary := currentSpeedURL()
	mbps, err := measureSpeedOne(tr, primary, onProgress, cancel)
	if err == nil {
		return mbps, nil
	}
	// Retry only on an answer from the test file's server that it is rate
	// limited. Connect errors, slow responses and cancellation are about the
	// configuration, not the file.
	if testFileStatus(err) != 429 {
		return mbps, err
	}
	fb := currentSpeedFallbackURL()
	if fb == "" || fb == primary {
		return mbps, err
	}
	return measureSpeedOne(tr, fb, onProgress, cancel)
}

// measureSpeedOne is a single attempt: one HTTP request bounded by Client.Timeout,
// the body is always closed via defer.
func measureSpeedOne(tr *http.Transport, urlStr string, onProgress func(float64), cancel <-chan struct{}) (float64, error) {
	sd := currentSpeedDuration()
	sc := &http.Client{Transport: tr, Timeout: sd + 5*time.Second}
	req, err := http.NewRequest("GET", withCacheBuster(urlStr), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", speedUserAgent)
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := sc.Do(req)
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
	deadline := start.Add(sd)
	lastReport := start
	for time.Now().Before(deadline) {
		if cancel != nil {
			select {
			case <-cancel:
				return 0, errSpeedCancelled
			default:
			}
		}
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			total += int64(n)
		}
		now := time.Now()
		if onProgress != nil && now.Sub(lastReport) >= 400*time.Millisecond && total > 0 {
			onProgress(round2(float64(total) / now.Sub(start).Seconds() / bytesPerMB))
			lastReport = now
		}
		if rerr != nil {
			break
		}
	}
	elapsed := time.Since(start)
	if total == 0 {
		return 0, fmt.Errorf("no data received")
	}
	if total < minSpeedBytes {
		return 0, fmt.Errorf("tiny response (%d B) — proxy relay closed early", total)
	}
	secs := elapsed.Seconds()
	if secs < 0.001 {
		secs = 0.001
	}
	return round2(float64(total) / secs / bytesPerMB), nil
}

// checkExitIP determines the real exit IP through the engine's transport.
// Queries an external service and returns the IP string or "". A closed cancel
// (Stop, a new run) ends the request at once: four services at 5 s each held a
// stopped run for up to 20 s.
func checkExitIP(tr *http.Transport, cancel <-chan struct{}) string {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		select {
		case <-cancel: // nil never fires
			stop()
		case <-ctx.Done():
		}
	}()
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
	fmt.Printf("⚠  %s %s: the test stopped on an internal error: %v\n", what, entry.snap().Name, r)
}

func runPingForEntry(entry *ConfigEntry, cancel <-chan struct{}) {
	// A fault inside one test ends that test, not the program: these run on
	// their own goroutines, where an unrecovered panic takes the whole process.
	defer func() {
		if r := recover(); r != nil {
			testPanicked(entry, "ping", r)
			entry.mu.Lock()
			entry.Status, entry.Delay, entry.PingErr = PingFailed, -1, "internal error"
			entry.mu.Unlock()
		}
	}()
	n, err := parseNode(entry.Raw)
	if err != nil {
		entry.mu.Lock()
		entry.Status = PingFailed
		entry.PingErr = err.Error()
		entry.mu.Unlock()
		return
	}
	entry.mu.Lock()
	entry.Protocol = string(n.Kind)
	entry.mu.Unlock()
	if reason := nodeUnsupportedReason(n); reason != "" {
		entry.mu.Lock()
		entry.Status = PingFailed
		entry.Delay = -1
		entry.PingErr = reason
		entry.mu.Unlock()
		return
	}
	if err = withEngine(n, pingTestBudget(), func(tr *http.Transport) error {
		delay, e := measurePing(tr, cancel)
		if e != nil && errors.Is(e, errPingCancelled) {
			// Cancelled (Stop/Reload) — leave the row pending, don't mark it failed.
			entry.mu.Lock()
			entry.Status = PingPending
			entry.Delay = -1
			entry.PingErr = ""
			entry.mu.Unlock()
			return nil
		}
		entry.mu.Lock()
		if e != nil || delay < 0 {
			entry.Status = PingFailed
			entry.Delay = -1
			entry.PingErr = cleanPingErr(e)
			entry.mu.Unlock()
			return nil
		}
		entry.Status = PingOK
		entry.Delay = delay
		entry.PingErr = ""
		entry.mu.Unlock()

		// Ping succeeded — determine the exit IP (while xray is still running)
		if exitIP := checkExitIP(tr, cancel); exitIP != "" {
			entry.mu.Lock()
			entry.ExitIP = exitIP
			entry.mu.Unlock()
		}
		return nil
	}); err != nil {
		entry.mu.Lock()
		entry.Status = PingFailed
		entry.Delay = -1
		entry.PingErr = shortErr(err.Error())
		entry.mu.Unlock()
	}
}

func runPingAll() {
	if !atomic.CompareAndSwapInt32(&app.pingRunning, 0, 1) {
		return
	}
	defer atomic.StoreInt32(&app.pingRunning, 0)
	atomic.StoreInt32(&app.pingStop, 0) // reset the stop flag
	cancel := app.resetPingCancel()

	app.mu.RLock()
	allEntries := make([]*ConfigEntry, len(app.entries))
	copy(allEntries, app.entries)
	app.mu.RUnlock()

	// Reset status only for valid configs
	for _, e := range allEntries {
		e.mu.Lock()
		if e.PingErr != "parse error" {
			e.Status = PingPending
			e.Delay = -1
			e.PingErr = ""
			e.ExitIP = "" // the last run's: this one may not find it out
		}
		e.mu.Unlock()
	}

	// Split: invalid (parse error) configs aren't tested and aren't counted in progress
	var testable []*ConfigEntry
	parseFailedCount := 0
	for _, e := range allEntries {
		if e.PingErr == "parse error" {
			parseFailedCount++
		} else {
			testable = append(testable, e)
		}
	}

	app.broadcast(SSEEvent{Type: "ping_start", Payload: map[string]interface{}{
		"testable":     len(testable),
		"parse_failed": parseFailedCount,
		"total":        len(allEntries),
	}})

	sem := make(chan struct{}, currentPingConcurrency())
	var wg sync.WaitGroup
	var done, alive int64
	start := time.Now()

	for _, ent := range testable {
		wg.Add(1)
		go func(e *ConfigEntry) {
			defer wg.Done()
			sem <- struct{}{} // wait for a free slot
			defer func() { <-sem }()

			// Check the stop flag AFTER acquiring the semaphore slot.
			// This is where it must happen: by the time the loop starts all
			// goroutines are already created (go is non-blocking), so the
			// only place to stop them is after
			// they got their go-ahead through the semaphore.
			if atomic.LoadInt32(&app.pingStop) == 1 {
				// Don't test, just update the progress counters
				n := atomic.AddInt64(&done, 1)
				app.broadcast(SSEEvent{Type: "ping_progress", Payload: map[string]interface{}{
					"done":    n,
					"total":   int64(len(testable)),
					"alive":   atomic.LoadInt64(&alive),
					"elapsed": time.Since(start).Milliseconds(),
				}})
				return
			}

			e.mu.Lock()
			e.Status = PingTesting
			e.mu.Unlock()
			app.broadcast(SSEEvent{Type: "entry_update", Payload: e.snap()})

			runPingForEntry(e, cancel)
			n := atomic.AddInt64(&done, 1)
			if e.Status == PingOK {
				atomic.AddInt64(&alive, 1)
			}
			app.broadcast(SSEEvent{Type: "entry_update", Payload: e.snap()})
			app.broadcast(SSEEvent{Type: "ping_progress", Payload: map[string]interface{}{
				"done":    n,
				"total":   int64(len(testable)),
				"alive":   atomic.LoadInt64(&alive),
				"elapsed": time.Since(start).Milliseconds(),
			}})
		}(ent)
	}

	wg.Wait()

	stopped := atomic.LoadInt32(&app.pingStop) == 1
	app.broadcast(SSEEvent{Type: "ping_done", Payload: map[string]interface{}{
		"testable":     int64(len(testable)),
		"done":         atomic.LoadInt64(&done),
		"alive":        atomic.LoadInt64(&alive),
		"elapsed":      time.Since(start).Milliseconds(),
		"stopped":      stopped,
		"parse_failed": parseFailedCount,
	}})
}

// ─────────────────────────────────────────────────────────────────────────────
// Stage 2: Speed (re-ping + speed measurement in one xray session)
// ─────────────────────────────────────────────────────────────────────────────

func runSpeedForEntry(entry *ConfigEntry, cancel <-chan struct{}) {
	defer func() { // see runPingForEntry
		if r := recover(); r != nil {
			testPanicked(entry, "speed", r)
			entry.mu.Lock()
			entry.SpeedStatus, entry.SpeedMBps, entry.SpeedLive, entry.SpeedErr = SpeedFailed, 0, 0, "internal error"
			entry.mu.Unlock()
		}
	}()
	n, err := parseNode(entry.Raw)
	if err != nil {
		entry.mu.Lock()
		entry.SpeedStatus = SpeedFailed
		entry.SpeedErr = "parse error"
		entry.mu.Unlock()
		return
	}
	entry.mu.Lock()
	entry.Protocol = string(n.Kind)
	entry.mu.Unlock()
	if reason := nodeUnsupportedReason(n); reason != "" {
		entry.mu.Lock()
		entry.SpeedStatus = SpeedFailed
		entry.SpeedErr = reason
		entry.mu.Unlock()
		return
	}

	err = withEngine(n, speedTestBudget(), func(tr *http.Transport) error {
		// Re-ping (warms up the tunnel AND gives a fresh delay)
		delay, pingErr := measurePing(tr, cancel)
		if pingErr != nil && errors.Is(pingErr, errPingCancelled) {
			// Cancelled — leave the row in its current (reping) state.
			return nil
		}
		entry.mu.Lock()
		if pingErr != nil || delay < 0 {
			entry.SpeedStatus = SpeedSkipped
			entry.SpeedDelay = -1
			entry.SpeedMBps = 0
			entry.SpeedErr = "ping: " + cleanPingErr(pingErr)
			entry.mu.Unlock()
			app.broadcast(SSEEvent{Type: "entry_update", Payload: entry.snap()})
			return nil
		}
		entry.SpeedDelay = delay
		entry.SpeedStatus = SpeedTesting
		entry.SpeedLive = 0
		entry.mu.Unlock()
		app.broadcast(SSEEvent{Type: "entry_update", Payload: entry.snap()})

		// Speed measurement with live updates
		mbps, sErr := measureSpeed(tr, func(live float64) {
			entry.mu.Lock()
			entry.SpeedLive = live
			entry.mu.Unlock()
			app.broadcast(SSEEvent{Type: "entry_update", Payload: entry.snap()})
		}, cancel)

		if sErr != nil && errors.Is(sErr, errSpeedCancelled) {
			// Cancelled mid-download — leave as-is, don't mark failed.
			entry.mu.Lock()
			entry.SpeedLive = 0
			entry.mu.Unlock()
			return nil
		}

		entry.mu.Lock()
		defer entry.mu.Unlock()
		entry.SpeedLive = 0
		if code := testFileStatus(sErr); code != 0 {
			// The configuration answered; the test file's server refused.
			entry.SpeedStatus = SpeedSkipped
			entry.SpeedMBps = 0
			entry.SpeedErr = "test file: " + sErr.Error()
		} else if sErr != nil {
			entry.SpeedStatus = SpeedFailed
			entry.SpeedMBps = 0
			entry.SpeedErr = shortErr(sErr.Error())
		} else {
			entry.SpeedStatus = SpeedOK
			entry.SpeedMBps = mbps
			entry.SpeedErr = ""
		}
		return nil
	})

	if err != nil {
		entry.mu.Lock()
		if entry.SpeedStatus == SpeedReping || entry.SpeedStatus == SpeedTesting {
			entry.SpeedStatus = SpeedFailed
			entry.SpeedErr = shortErr(err.Error())
			entry.SpeedLive = 0
		}
		entry.mu.Unlock()
	}
}

func runSpeedAll() {
	if !atomic.CompareAndSwapInt32(&app.speedRunning, 0, 1) {
		return
	}
	defer atomic.StoreInt32(&app.speedRunning, 0)
	atomic.StoreInt32(&app.speedStop, 0)
	cancel := app.resetSpeedCancel()

	// Take only PingOK configs from stage 1
	app.mu.RLock()
	var candidates []*ConfigEntry
	for _, e := range app.entries {
		snap := e.snap()
		if snap.Status == PingOK {
			candidates = append(candidates, e)
		}
	}
	app.mu.RUnlock()

	if len(candidates) == 0 {
		app.broadcast(SSEEvent{Type: "speed_done", Payload: map[string]interface{}{
			"total": 0, "ok": 0, "elapsed": 0,
		}})
		return
	}

	// Sort by ping (best first — optimistic)
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Delay < candidates[j].Delay
	})

	// Initialize SpeedStatus = pending for all candidates
	for _, e := range candidates {
		e.mu.Lock()
		e.SpeedStatus = SpeedPending
		e.SpeedDelay = -1
		e.SpeedMBps = 0
		e.SpeedLive = 0
		e.SpeedErr = ""
		e.mu.Unlock()
		app.broadcast(SSEEvent{Type: "entry_update", Payload: e.snap()})
	}

	app.broadcast(SSEEvent{Type: "speed_start", Payload: map[string]interface{}{
		"total": len(candidates),
	}})

	sem := make(chan struct{}, currentSpeedConcurrency())
	var wg sync.WaitGroup
	var done, ok int64
	start := time.Now()

	for _, ent := range candidates {
		// Check the stop flag before each new test
		if atomic.LoadInt32(&app.speedStop) == 1 {
			ent.mu.Lock()
			ent.SpeedStatus = SpeedSkipped
			ent.SpeedErr = "stopped"
			ent.mu.Unlock()
			app.broadcast(SSEEvent{Type: "entry_update", Payload: ent.snap()})
			continue
		}

		wg.Add(1)
		go func(e *ConfigEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			// Re-check the stop flag after acquiring the semaphore
			if atomic.LoadInt32(&app.speedStop) == 1 {
				e.mu.Lock()
				e.SpeedStatus = SpeedSkipped
				e.SpeedErr = "stopped"
				e.mu.Unlock()
				app.broadcast(SSEEvent{Type: "entry_update", Payload: e.snap()})
				atomic.AddInt64(&done, 1)
				return
			}

			e.mu.Lock()
			e.SpeedStatus = SpeedReping
			e.mu.Unlock()
			app.broadcast(SSEEvent{Type: "entry_update", Payload: e.snap()})

			runSpeedForEntry(e, cancel)

			n := atomic.AddInt64(&done, 1)
			if e.SpeedStatus == SpeedOK {
				atomic.AddInt64(&ok, 1)
			}
			app.broadcast(SSEEvent{Type: "entry_update", Payload: e.snap()})
			app.broadcast(SSEEvent{Type: "speed_progress", Payload: map[string]interface{}{
				"done":    n,
				"total":   int64(len(candidates)),
				"ok":      atomic.LoadInt64(&ok),
				"elapsed": time.Since(start).Milliseconds(),
			}})
		}(ent)
	}

	wg.Wait()
	app.broadcast(SSEEvent{Type: "speed_done", Payload: map[string]interface{}{
		"total":   len(candidates),
		"ok":      atomic.LoadInt64(&ok),
		"elapsed": time.Since(start).Milliseconds(),
	}})
}
