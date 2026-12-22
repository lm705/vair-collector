package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// HTTP handlers
// ─────────────────────────────────────────────────────────────────────────────

func handleSSE(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", 500)
		return
	}
	send := func(ev SSEEvent) {
		d, _ := json.Marshal(ev)
		fmt.Fprintf(w, "data: %s\n\n", d)
		flusher.Flush()
	}

	ch := make(chan SSEEvent, 256)
	app.addClient(ch)
	defer app.removeClient(ch)

	app.mu.RLock()
	srcs := make([]*SourceEntry, len(app.sources))
	copy(srcs, app.sources)
	ents := make([]*ConfigEntry, len(app.entries))
	copy(ents, app.entries)
	app.mu.RUnlock()

	if len(srcs) > 0 {
		send(SSEEvent{Type: "sources_init", Payload: srcs})
	}
	if len(ents) > 0 {
		snaps := make([]ConfigEntry, len(ents))
		for i, e := range ents {
			snaps[i] = e.snap()
		}
		send(SSEEvent{Type: "fetch_done", Payload: map[string]interface{}{
			"total":   len(ents),
			"entries": snaps,
		}})
	}
	send(SSEEvent{Type: "server_info", Payload: map[string]interface{}{
		"xray":              app.xrayBin,
		"ping_url":          currentPingURL(),
		"speed_url":         currentSpeedURL(),
		"ping_rounds":       pingRounds,
		"ping_concurrency":  currentPingConcurrency(),
		"speed_concurrency": currentSpeedConcurrency(),
		"sources":           len(getSources()),
	}})

	// Send schedule logs to a new client (on reconnect)
	app.schedMu.Lock()
	if len(app.schedLogs) > 0 {
		logs := make([]SchedRunLog, len(app.schedLogs))
		copy(logs, app.schedLogs)
		app.schedMu.Unlock()
		send(SSEEvent{Type: "sched_logs_init", Payload: logs})
	} else {
		app.schedMu.Unlock()
	}
	if atomic.LoadInt32(&app.schedRunning) == 1 {
		send(SSEEvent{Type: "sched_running", Payload: true})
	}
	if metas := snapshotMetas(); len(metas) > 0 {
		send(SSEEvent{Type: "snapshots", Payload: metas})
	}

	ctx := r.Context()
	for {
		select {
		case ev := <-ch:
			send(ev)
		case <-ctx.Done():
			return
		}
	}
}

func handleFetch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	// Re-fetching wipes app.entries and rebuilds it; doing that while a ping /
	// speed / auto-run is iterating the entries breaks the running test. Refuse
	// and let the caller know — the scheduler does its own fetch in-loop.
	if atomic.LoadInt32(&app.fetchRunning) == 1 ||
		atomic.LoadInt32(&app.pingRunning) == 1 ||
		atomic.LoadInt32(&app.speedRunning) == 1 ||
		atomic.LoadInt32(&app.schedRunning) == 1 {
		http.Error(w, "a test or auto-run is in progress", 409)
		return
	}
	go fetchAll()
	w.WriteHeader(200)
	w.Write([]byte("ok"))
}

func handlePingAll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if atomic.LoadInt32(&app.pingRunning) == 1 {
		http.Error(w, "already running", 409)
		return
	}
	app.mu.RLock()
	empty := len(app.entries) == 0
	app.mu.RUnlock()
	if empty {
		http.Error(w, "no configs loaded", 400)
		return
	}
	go runPingAll()
	w.WriteHeader(200)
	w.Write([]byte("ok"))
}

func handleSpeedAll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if atomic.LoadInt32(&app.speedRunning) == 1 {
		http.Error(w, "already running", 409)
		return
	}
	if atomic.LoadInt32(&app.pingRunning) == 1 {
		http.Error(w, "ping still running", 409)
		return
	}
	app.mu.RLock()
	empty := len(app.entries) == 0
	app.mu.RUnlock()
	if empty {
		http.Error(w, "no configs loaded", 400)
		return
	}
	go runSpeedAll()
	w.WriteHeader(200)
	w.Write([]byte("ok"))
}

func handlePingStop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	atomic.StoreInt32(&app.pingStop, 1)
	app.signalPingStop() // abort tests that are running right now
	w.WriteHeader(200)
	w.Write([]byte("stop requested"))
}

func handleSpeedStop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	atomic.StoreInt32(&app.speedStop, 1)
	app.signalSpeedStop()
	w.WriteHeader(200)
	w.Write([]byte("stop requested"))
}

func handleScheduleStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if atomic.LoadInt32(&app.schedRunning) == 1 {
		http.Error(w, "already running", 409)
		return
	}
	var cfg SchedConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil || cfg.IntervalMin <= 0 {
		cfg.IntervalMin = 120
	}
	if cfg.DelayMin < 0 {
		cfg.DelayMin = 0
	}
	// Persist the schedule config so it survives a page reload.
	settingsMu.Lock()
	appSettings.Schedule = cfg
	settingsMu.Unlock()
	saveSettings()
	go runScheduleLoop(cfg)
	w.WriteHeader(200)
	w.Write([]byte("ok"))
}

func handleScheduleStop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	atomic.StoreInt32(&app.schedStop, 1)
	// Also abort whatever ping/speed the scheduled run is executing right now —
	// raise the per-stage flags AND signal in-flight tests to cancel, exactly like
	// the Stage 1 / Stage 2 stop buttons do. Without this the current (possibly
	// huge) test runs to completion before the loop notices the stop.
	atomic.StoreInt32(&app.pingStop, 1)
	atomic.StoreInt32(&app.speedStop, 1)
	app.signalPingStop()
	app.signalSpeedStop()
	w.WriteHeader(200)
	w.Write([]byte("ok"))
}

func handleScheduleLogs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Content-Type", "application/json")
	app.schedMu.Lock()
	logs := make([]SchedRunLog, len(app.schedLogs))
	copy(logs, app.schedLogs)
	app.schedMu.Unlock()
	json.NewEncoder(w).Encode(logs)
}

func handleScheduleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"running": atomic.LoadInt32(&app.schedRunning) == 1,
	})
}

func handleExportPing(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	app.mu.RLock()
	entries := make([]*ConfigEntry, len(app.entries))
	copy(entries, app.entries)
	app.mu.RUnlock()

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="vless_ping_ok.txt"`)

	type namedLine struct{ renamed, name string }
	var lines []namedLine
	for _, e := range entries {
		snap := e.snap()
		if snap.Status == PingOK && snap.Delay > 0 {
			r := geoRenameRaw(snap.Raw, snap.ExitIP, isSrcCIDR(snap.SrcIdx))
			n := r
			if idx := strings.LastIndex(r, "#"); idx >= 0 {
				n = urlDecode(r[idx+1:])
			}
			lines = append(lines, namedLine{r, n})
		}
	}
	sort.SliceStable(lines, func(i, j int) bool {
		iRU := strings.Contains(lines[i].name, "Russia")
		jRU := strings.Contains(lines[j].name, "Russia")
		if iRU != jRU {
			return !iRU
		}
		return lines[i].name < lines[j].name
	})
	bw := bufio.NewWriter(w)
	for _, l := range lines {
		fmt.Fprintln(bw, l.renamed)
	}
	bw.Flush()
}

func handleExportSpeed(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	app.mu.RLock()
	entries := make([]*ConfigEntry, len(app.entries))
	copy(entries, app.entries)
	app.mu.RUnlock()

	// Only those with SpeedOK
	var ok []ConfigEntry
	for _, e := range entries {
		snap := e.snap()
		if snap.SpeedStatus == SpeedOK && snap.SpeedMBps > 0 {
			ok = append(ok, snap)
		}
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="vless_speed_ok.txt"`)

	type namedLine struct{ renamed, name string }
	var lines []namedLine
	for _, e := range ok {
		r := geoRenameRaw(e.Raw, e.ExitIP, isSrcCIDR(e.SrcIdx))
		n := r
		if idx := strings.LastIndex(r, "#"); idx >= 0 {
			n = urlDecode(r[idx+1:])
		}
		lines = append(lines, namedLine{r, n})
	}
	sort.SliceStable(lines, func(i, j int) bool {
		iRU := strings.Contains(lines[i].name, "Russia")
		jRU := strings.Contains(lines[j].name, "Russia")
		if iRU != jRU {
			return !iRU
		}
		return lines[i].name < lines[j].name
	})
	bw := bufio.NewWriter(w)
	for _, l := range lines {
		fmt.Fprintln(bw, l.renamed)
	}
	bw.Flush()
}

// ─────────────────────────────────────────────────────────────────────────────
// API: Settings (testing timings/timeouts/URLs) + Sources
// ─────────────────────────────────────────────────────────────────────────────

// handleSettings GET returns the effective settings; POST updates
// timings/timeouts/URLs (but NOT sources — see handleSources) and writes to disk.
func handleSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodPost {
		var in AppSettings
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "bad json", 400)
			return
		}
		settingsMu.Lock()
		appSettings.PingTestURL = strings.TrimSpace(in.PingTestURL)
		appSettings.SpeedTestURL = strings.TrimSpace(in.SpeedTestURL)
		appSettings.SpeedTestURLFallback = strings.TrimSpace(in.SpeedTestURLFallback)
		appSettings.PingTimeoutMs = in.PingTimeoutMs
		appSettings.WarmupTimeoutMs = in.WarmupTimeoutMs
		appSettings.SpeedDurationSec = in.SpeedDurationSec
		appSettings.PingConcurrency = in.PingConcurrency
		appSettings.SpeedConcurrency = in.SpeedConcurrency
		appSettings.GithubOwner = strings.TrimSpace(in.GithubOwner)
		appSettings.GithubRepo = strings.TrimSpace(in.GithubRepo)
		appSettings.GithubFile = strings.TrimSpace(in.GithubFile)
		appSettings.GithubPAT = strings.TrimSpace(in.GithubPAT)
		appSettings.SnapshotKeep = in.SnapshotKeep
		// Only update the rename flag when present (nil = field omitted), so a
		// partial save never silently resets the user's choice. The GeoIP database
		// paths are managed by /api/geodb and left untouched here.
		if in.RenameEnabled != nil {
			appSettings.RenameEnabled = in.RenameEnabled
		}
		// Protocol selection: keep only recognised protocol names. An empty result
		// is stored as-is and interpreted as "all enabled" at read time.
		appSettings.EnabledProtocols = cleanProtocols(in.EnabledProtocols)
		// GitHub publish targets: keep only entries with a non-empty file.
		var ghTargets []PublishTarget
		for _, t := range in.GithubTargets {
			if strings.TrimSpace(t.File) != "" {
				ghTargets = append(ghTargets, PublishTarget{File: strings.TrimSpace(t.File), Protocols: cleanProtocols(t.Protocols)})
			}
		}
		appSettings.GithubTargets = ghTargets
		settingsMu.Unlock()
		saveSettings()
		w.Write([]byte("ok"))
		return
	}

	// GET — effective values (with defaults/clamps applied).
	settingsMu.RLock()
	fbRaw := strings.TrimSpace(appSettings.SpeedTestURLFallback)
	settingsMu.RUnlock()
	fb := fbRaw
	if fbRaw == "" {
		fb = speedFallbackDefaultURL // show the default in the field; empty = default
	}

	geoCountryLoaded, geoASNLoaded := geoDBLoaded()

	// Report the effective protocol selection: an unset list means all enabled.
	ep := enabledProtocols()
	if len(ep) == 0 {
		ep = append([]string(nil), allProtocols...)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"sources":                 getSources(),
		"ping_test_url":           currentPingURL(),
		"speed_test_url":          currentSpeedURL(),
		"speed_test_url_fallback": fb,
		"ping_timeout_ms":         int(currentPingTimeout() / time.Millisecond),
		"warmup_timeout_ms":       int(currentWarmupTimeout() / time.Millisecond),
		"speed_duration_sec":      int(currentSpeedDuration() / time.Second),
		"ping_concurrency":        currentPingConcurrency(),
		"speed_concurrency":       currentSpeedConcurrency(),
		"github_owner":            currentGithubOwner(),
		"github_repo":             currentGithubRepo(),
		"github_file":             currentGithubFile(),
		"github_pat":              currentGithubPAT(),
		"schedule":                currentSchedule(),
		"snapshot_keep":           currentSnapshotKeep(),
		"rename_enabled":          renameEnabled(),
		"geo_country_path":        currentGeoCountryPath(),
		"geo_asn_path":            currentGeoASNPath(),
		"geo_country_loaded":      geoCountryLoaded,
		"geo_asn_loaded":          geoASNLoaded,
		"enabled_protocols":       ep,
		"all_protocols":           allProtocols,
		"github_targets":          githubTargets(),
		"singbox_available":       currentSingboxBin() != "",
		"xray_path":               settingsEnginePath("xray"), // user override ("" = auto)
		"xray_effective":          currentXrayBin(),           // actually used
		"xray_found":              engineFound(currentXrayBin()),
		"singbox_path":            settingsEnginePath("singbox"),
		"singbox_effective":       currentSingboxBin(),
		"singbox_found":           currentSingboxBin() != "" && engineFound(currentSingboxBin()),
		"engine_versions":         engineVersionsInfo(),
	})
}

// engineVersionsInfo is the version of each configured engine and, when it is
// older than the one the probe configs are written for, a note saying so.
func engineVersionsInfo() map[string]interface{} {
	xv := engineVersion(engineXray, currentXrayBin())
	sv := engineVersion(engineSingbox, currentSingboxBin())
	return map[string]interface{}{
		"xray":           xv,
		"xray_note":      engineVersionNote(engineXray, xv),
		"xray_tested":    testedXrayVersion,
		"singbox":        sv,
		"singbox_note":   engineVersionNote(engineSingbox, sv),
		"singbox_tested": testedSingboxVersion,
	}
}

// settingsEnginePath returns the user-selected override path for an engine
// ("" when unset, i.e. the startup/auto binary is used).
func settingsEnginePath(kind string) string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	if kind == "xray" {
		return strings.TrimSpace(appSettings.XrayPath)
	}
	return strings.TrimSpace(appSettings.SingboxPath)
}

// engineFound reports whether an engine binary can be located (absolute path
// exists, or a bare name resolves on PATH).
func engineFound(bin string) bool {
	bin = strings.TrimSpace(bin)
	if bin == "" {
		return false
	}
	if _, err := os.Stat(bin); err == nil {
		return true
	}
	if _, err := exec.LookPath(bin); err == nil {
		return true
	}
	return false
}

// handleEngine sets or clears the location of an engine binary. POST ?kind=xray|
// singbox with the chosen absolute path as the request body stores it (after
// checking the file exists); POST ?kind=...&action=clear reverts to auto.
func handleEngine(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	kind := r.URL.Query().Get("kind")
	if kind != "xray" && kind != "singbox" {
		writeEngineStatus(w, false, "unknown engine (expected xray or singbox)")
		return
	}
	if r.URL.Query().Get("action") == "clear" {
		setEnginePath(kind, "")
		writeEngineStatus(w, true, "")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		writeEngineStatus(w, false, "read path: "+err.Error())
		return
	}
	path := strings.TrimSpace(string(body))
	if path == "" {
		writeEngineStatus(w, false, "empty path")
		return
	}
	if _, err := os.Stat(path); err != nil {
		writeEngineStatus(w, false, "file not found: "+path)
		return
	}
	// Validate that the chosen file really is the expected engine — running it
	// with `version` and checking the output — so an arbitrary file can't be
	// accepted as xray / sing-box.
	if err := validateEngineBinary(kind, path); err != nil {
		writeEngineStatus(w, false, err.Error())
		return
	}
	setEnginePath(kind, path)
	writeEngineStatus(w, true, "")
}

// validateEngineBinary runs the binary's `version` command and checks the output
// identifies it as the expected engine (xray / sing-box), so an arbitrary file
// can't be accepted.
func validateEngineBinary(kind, path string) error {
	want := "xray"
	if kind == "singbox" {
		want = "sing-box"
	}
	run := func(arg string) string {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, arg)
		hideProcessAttr(cmd) // no console flash
		out, _ := cmd.CombinedOutput()
		return strings.ToLower(string(out))
	}
	// `version` is used by both engines; xray also historically accepts `-version`.
	if strings.Contains(run("version"), want) || strings.Contains(run("-version"), want) {
		return nil
	}
	return fmt.Errorf("this file doesn't look like %s (its version output didn't identify it)", want)
}

// writeEngineStatus responds with the current engine selection + found state.
func writeEngineStatus(w http.ResponseWriter, ok bool, errMsg string) {
	writeJSON(w, map[string]interface{}{
		"ok":                ok,
		"error":             errMsg,
		"xray_path":         settingsEnginePath("xray"),
		"xray_effective":    currentXrayBin(),
		"xray_found":        engineFound(currentXrayBin()),
		"singbox_path":      settingsEnginePath("singbox"),
		"singbox_effective": currentSingboxBin(),
		"singbox_found":     currentSingboxBin() != "" && engineFound(currentSingboxBin()),
		"singbox_available": currentSingboxBin() != "",
		"engine_versions":   engineVersionsInfo(),
	})
}

// handleSnapshotData returns a snapshot's full entries + sources for read-only
// viewing in a separate browser tab (the page opened at /?snapshot=ID).
func handleSnapshotData(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil {
		http.Error(w, "bad id", 400)
		return
	}
	ents, srcs, ok := snapshotData(id)
	if !ok {
		http.Error(w, "not found", 404)
		return
	}
	snaps := make([]ConfigEntry, len(ents))
	for i, e := range ents {
		snaps[i] = e.snap()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"sources": srcs,
		"entries": snaps,
	})
}

// handleSnapshotRenamePreview is the rename preview for a snapshot's entries
// (used by the Rename tab of the read-only snapshot view).
func handleSnapshotRenamePreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil {
		http.Error(w, "bad id", 400)
		return
	}
	ents, _, ok := snapshotData(id)
	if !ok {
		http.Error(w, "not found", 404)
		return
	}
	snaps := make([]ConfigEntry, len(ents))
	for i, e := range ents {
		snaps[i] = e.snap()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(renderRenamePreview(snaps, queryFloat(r, "min_speed")))
}

// handleScheduleSave persists the Auto Run schedule settings (without starting a
// run) so they survive a page reload.
func handleScheduleSave(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	var cfg SchedConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	settingsMu.Lock()
	appSettings.Schedule = cfg
	settingsMu.Unlock()
	saveSettings()
	w.Write([]byte("ok"))
}

// handleSources POST replaces the source list and writes it to disk.
// No re-fetch here: the frontend calls /api/fetch ("Apply & Reload")
// explicitly, so add/remove edits don't trigger a re-fetch on every action.
func handleSources(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	var in struct {
		Sources []SourceDef `json:"sources"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	var clean []SourceDef
	for _, s := range in.Sources {
		u := strings.TrimSpace(s.URL)
		if u == "" {
			continue
		}
		clean = append(clean, SourceDef{URL: u, Group: strings.TrimSpace(s.Group), Disabled: s.Disabled, File: strings.TrimSpace(s.File)})
	}
	settingsMu.Lock()
	appSettings.Sources = clean
	settingsMu.Unlock()
	saveSettings()
	w.Write([]byte("ok"))
}

// handleExport returns the full settings document (the on-disk JSON) so the user
// can back it up or move it to another machine.
func handleExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Content-Type", "application/json")
	settingsMu.RLock()
	data, err := json.MarshalIndent(appSettings, "", "  ")
	settingsMu.RUnlock()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Write(data)
}

// handleImport replaces all settings with an uploaded settings document and
// writes it to disk. The frontend reloads afterwards to re-render from the new
// state; sources take effect on the next Reload.
func handleImport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	var in AppSettings
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "bad json: "+err.Error(), 400)
		return
	}
	settingsMu.Lock()
	appSettings = in
	settingsMu.Unlock()
	saveSettings()
	// The imported settings may point the GeoIP databases at different files.
	reloadGeoDatabases()
	w.Write([]byte("ok"))
}

// handleOpenFolder opens the settings storage directory in the system file
// manager (Explorer on Windows) so the user can see the settings file.
func handleOpenFolder(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	dir := settingsDir()
	if err := os.MkdirAll(dir, 0755); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("explorer.exe", dir)
	case "darwin":
		cmd = exec.Command("open", dir)
	default:
		cmd = exec.Command("xdg-open", dir)
	}
	if err := cmd.Start(); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	go cmd.Wait() // explorer.exe returns exit 1 even on success; ignore.
	w.Write([]byte("ok"))
}

// geoDBFilename maps a database kind to the on-disk filename used when a user
// uploads a MaxMind database (stored inside the per-user settings directory).
func geoDBFilename(kind string) string {
	switch kind {
	case "country":
		return countryDBFile
	case "asn":
		return asnDBFile
	}
	return ""
}

// writeGeoStatus responds with the current GeoIP database selection + load state.
func writeGeoStatus(w http.ResponseWriter, ok bool, errMsg string) {
	country, asn := geoDBLoaded()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"ok":                 ok,
		"error":              errMsg,
		"geo_country_path":   currentGeoCountryPath(),
		"geo_asn_path":       currentGeoASNPath(),
		"geo_country_loaded": country,
		"geo_asn_loaded":     asn,
	})
}

// handleGeoDB manages the user-selected MaxMind GeoLite2 databases used for
// config renaming. POST ?kind=country|asn with the .mmdb bytes as the request
// body stores the file in the settings directory, validates it, and reloads the
// GeoIP resolver. POST ?kind=...&action=clear removes the selection.
func handleGeoDB(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	kind := r.URL.Query().Get("kind")
	fname := geoDBFilename(kind)
	if fname == "" {
		writeGeoStatus(w, false, "unknown database kind (expected country or asn)")
		return
	}
	dest := filepath.Join(settingsDir(), fname)

	// Clear: drop the stored file + path, then reload (falls back to auto-detect).
	if r.URL.Query().Get("action") == "clear" {
		setGeoPath(kind, "")
		os.Remove(dest)
		reloadGeoDatabases()
		writeGeoStatus(w, true, "")
		return
	}

	// Upload: read the body (the picked .mmdb), validate, store, reload.
	data, err := io.ReadAll(io.LimitReader(r.Body, 128<<20)) // 128 MB safety cap
	if err != nil {
		writeGeoStatus(w, false, "read upload: "+err.Error())
		return
	}
	if len(data) < 100 {
		writeGeoStatus(w, false, "file is empty or too small")
		return
	}
	if err := os.MkdirAll(settingsDir(), 0755); err != nil {
		writeGeoStatus(w, false, "create settings dir: "+err.Error())
		return
	}
	// Write to a temp file first and validate before committing.
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		writeGeoStatus(w, false, "write file: "+err.Error())
		return
	}
	if _, err := OpenMMDB(tmp); err != nil {
		os.Remove(tmp)
		writeGeoStatus(w, false, "not a valid MaxMind database: "+err.Error())
		return
	}
	if err := os.Rename(tmp, dest); err != nil {
		os.Remove(tmp)
		writeGeoStatus(w, false, "save file: "+err.Error())
		return
	}
	setGeoPath(kind, dest)
	reloadGeoDatabases()
	writeGeoStatus(w, true, "")
}

// ─────────────────────────────────────────────────────────────────────────────
// API: Rename Preview (Tab 4)
// ─────────────────────────────────────────────────────────────────────────────

func handleRenamePreview(w http.ResponseWriter, r *http.Request) {
	app.mu.RLock()
	src := make([]*ConfigEntry, len(app.entries))
	copy(src, app.entries)
	app.mu.RUnlock()
	ents := make([]ConfigEntry, len(src))
	for i, e := range src {
		ents[i] = e.snap()
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(renderRenamePreview(ents, queryFloat(r, "min_speed")))
}

type previewItem struct {
	OrigName string `json:"orig_name"`
	NewName  string `json:"new_name"`
	Host     string `json:"host"`
	ExitIP   string `json:"exit_ip"`
	Protocol string `json:"protocol"`
}

// renderRenamePreview filters (by min speed / ping-OK), dedups, renames and
// sorts entries exactly like publishToGithub — shared by the live and snapshot
// rename previews.
func renderRenamePreview(ents []ConfigEntry, minSpeed float64) []previewItem {
	var toPublish []ConfigEntry
	for _, s := range ents {
		if minSpeed > 0 {
			if s.SpeedStatus == SpeedOK && s.SpeedMBps >= minSpeed {
				toPublish = append(toPublish, s)
			}
		} else if s.Status == PingOK && s.Delay > 0 {
			toPublish = append(toPublish, s)
		}
	}

	seen := make(map[string]struct{})
	items := make([]previewItem, 0, len(toPublish))
	for _, e := range toPublish {
		key := canonicalKey(e.Raw)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		renamed := geoRenameRaw(e.Raw, e.ExitIP, isSrcCIDR(e.SrcIdx))
		// Default to the config's parsed display name (correct for vmess, whose
		// name lives in the base64 body, not a #fragment). Only override when the
		// renamed URL actually carries a #fragment (i.e. renaming produced a name).
		newName := e.Name
		if idx := strings.LastIndex(renamed, "#"); idx >= 0 {
			newName = urlDecode(renamed[idx+1:])
		}
		items = append(items, previewItem{OrigName: e.Name, NewName: newName, Host: e.Host, ExitIP: e.ExitIP, Protocol: e.Protocol})
	}

	sort.SliceStable(items, func(i, j int) bool {
		iRU := strings.Contains(items[i].NewName, "Russia")
		jRU := strings.Contains(items[j].NewName, "Russia")
		if iRU != jRU {
			return !iRU
		}
		return items[i].NewName < items[j].NewName
	})
	return items
}

// queryFloat parses a float query parameter (0 when absent/invalid).
func queryFloat(r *http.Request, key string) float64 {
	v := 0.0
	if s := r.URL.Query().Get(key); s != "" {
		fmt.Sscanf(s, "%f", &v)
	}
	return v
}
