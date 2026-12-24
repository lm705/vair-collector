package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// HTTP handlers
// ─────────────────────────────────────────────────────────────────────────────

func handleSSE(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	out := http.NewResponseController(w)
	send := func(ev SSEEvent) bool {
		d, err := json.Marshal(ev)
		if err != nil {
			return true
		}
		// A page that takes nothing for this long is asleep: it connects again
		// when it wakes up, and is sent everything anew.
		out.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := fmt.Fprintf(w, "data: %s\n\n", d); err != nil {
			return false
		}
		return out.Flush() == nil
	}

	// Asked for before the state is read: what changes meanwhile comes after it.
	queue := app.events.open()
	defer app.events.close(queue)

	send(SSEEvent{Type: "server_info", Payload: map[string]interface{}{
		"xray":              currentXrayBin(),
		"ping_url":          currentPingURL(),
		"speed_url":         currentSpeedURL(),
		"ping_rounds":       pingRounds,
		"ping_concurrency":  currentPingConcurrency(),
		"speed_concurrency": currentSpeedConcurrency(),
		"sources":           len(getSources()),
	}})
	ents, srcs := app.results()
	if len(srcs) > 0 {
		send(SSEEvent{Type: "sources_init", Payload: srcs})
	}
	if len(ents) > 0 {
		send(SSEEvent{Type: "fetch_done", Payload: map[string]interface{}{
			"total":   len(ents),
			"entries": snaps(ents),
		}})
	}
	// The runs so far (none of them, too: a page may be left from before a
	// restart of the collector).
	app.schedMu.Lock()
	logs := append([]SchedRunLog{}, app.schedLogs...)
	app.schedMu.Unlock()
	send(SSEEvent{Type: "sched_logs_init", Payload: logs})
	send(SSEEvent{Type: "snapshots", Payload: snapshotMetas()})
	for _, ev := range app.events.goingOn() {
		send(ev)
	}

	for {
		select {
		case <-queue.ready:
			for _, ev := range queue.take() {
				if !send(ev) {
					return
				}
			}
		case <-r.Context().Done():
			return
		}
	}
}

func handleFetch(w http.ResponseWriter, r *http.Request) {
	startJob(w, "the fetch", fetchAll)
}

// startTest is startJob for what needs a list.
func startTest(w http.ResponseWriter, name string, run func(context.Context)) {
	if ents, _ := app.results(); len(ents) == 0 {
		http.Error(w, "no configs loaded", 400)
		return
	}
	startJob(w, name, run)
}

func handlePingAll(w http.ResponseWriter, r *http.Request) {
	startTest(w, "the ping test", runPingAll)
}

func handleSpeedAll(w http.ResponseWriter, r *http.Request) {
	startTest(w, "the speed test", runSpeedAll)
}

// handleTestStop ends the test that runs now; one of Auto Run's ends that run,
// and Auto Run goes on to the next.
func handleTestStop(w http.ResponseWriter, r *http.Request) {
	running.cancel()
	w.Write([]byte("stop requested"))
}

func handleScheduleStart(w http.ResponseWriter, r *http.Request) {
	var cfg SchedConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	if cfg.IntervalMin <= 0 {
		cfg.IntervalMin = 120
	}
	cfg.DelayMin = max(cfg.DelayMin, 0)
	ctx, release, busy := autoRun.take(context.Background(), "Auto Run")
	if busy != "" {
		http.Error(w, busy+" is running", http.StatusConflict)
		return
	}
	// Persist the schedule config so it survives a page reload.
	settingsMu.Lock()
	appSettings.Schedule = cfg
	settingsMu.Unlock()
	keepSettings()
	go func() {
		runAutoRun(ctx, cfg)
		release() // before the page is told: it may start again at once
		app.broadcast(SSEEvent{Type: "sched_stopped"})
	}()
	w.Write([]byte("ok"))
}

func handleScheduleStop(w http.ResponseWriter, r *http.Request) {
	autoRun.cancel() // and with it the run that goes on, if one does
	w.Write([]byte("ok"))
}

func handleExportPing(w http.ResponseWriter, r *http.Request) {
	ents, srcs := liveResults()
	writeExport(w, "vless_ping_ok.txt", namedForOutput(passedTests(ents, 0, nil), srcs))
}

func handleExportSpeed(w http.ResponseWriter, r *http.Request) {
	ents, srcs := liveResults()
	// Any measured speed counts.
	writeExport(w, "vless_speed_ok.txt", namedForOutput(passedTests(ents, 1e-9, nil), srcs))
}

// writeExport sends the links as a file to save.
func writeExport(w http.ResponseWriter, name string, list []outConfig) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	io.WriteString(w, linksText(list))
}

// ─────────────────────────────────────────────────────────────────────────────
// API: Settings (testing timings/timeouts/URLs) + Sources
// ─────────────────────────────────────────────────────────────────────────────

// settingsSaved answers a request that changed the settings: they hold until the
// program ends in any case, and the page has to say so when that is all.
func settingsSaved(w http.ResponseWriter) {
	if err := saveSettings(); err != nil {
		http.Error(w, "in force until the collector is closed, but not written to disk: "+err.Error(), 500)
		return
	}
	w.Write([]byte("ok"))
}

// handleSettingsSave updates the timings, the test addresses and the GitHub
// destination (the sources have a handler of their own).
func handleSettingsSave(w http.ResponseWriter, r *http.Request) {
	// The token is never sent to the page (handleSettings), so an empty one
	// means "as it was"; taking it away is asked for in so many words.
	var in struct {
		AppSettings
		ForgetPAT bool `json:"github_pat_forget"`
	}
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
	if pat := strings.TrimSpace(in.GithubPAT); pat != "" || in.ForgetPAT {
		appSettings.GithubPAT = pat
	}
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
			ghTargets = append(ghTargets, PublishTarget{File: strings.TrimSpace(t.File), Protocols: cleanProtocols(t.Protocols), Title: strings.TrimSpace(t.Title)})
		}
	}
	appSettings.GithubTargets = ghTargets
	settingsMu.Unlock()
	settingsSaved(w)
}

// handleSettings returns the effective settings (with defaults/clamps applied).
// Of the GitHub token it says only whether there is one.
func handleSettings(w http.ResponseWriter, r *http.Request) {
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
		"github_pat_set":          currentGithubPAT() != "",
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
// singbox with the path of a file chosen in the dialog (handlePickFile) as the
// request body stores it; POST ?kind=...&action=clear reverts to auto.
func handleEngine(w http.ResponseWriter, r *http.Request) {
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
	if !wasPicked(path) { // it is about to be run
		writeEngineStatus(w, false, "choose the file with the button")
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
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"sources": srcs,
		"entries": snaps(ents),
	})
}

// handleSnapshotRenamePreview is the rename preview for a snapshot's entries
// (used by the Rename tab of the read-only snapshot view).
func handleSnapshotRenamePreview(w http.ResponseWriter, r *http.Request) {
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
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(renamePreview(snaps(ents), srcs, queryFloat(r, "min_speed")))
}

// handleScheduleSave persists the Auto Run schedule settings (without starting a
// run) so they survive a page reload.
func handleScheduleSave(w http.ResponseWriter, r *http.Request) {
	var cfg SchedConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	settingsMu.Lock()
	appSettings.Schedule = cfg
	settingsMu.Unlock()
	settingsSaved(w)
}

// handleSources POST replaces the source list and writes it to disk.
// No re-fetch here: the frontend calls /api/fetch ("Apply & Reload")
// explicitly, so add/remove edits don't trigger a re-fetch on every action.
func handleSources(w http.ResponseWriter, r *http.Request) {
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
	settingsSaved(w)
}

// handleExport returns the full settings document (the on-disk JSON) so the user
// can back it up or move it to another machine.
func handleExport(w http.ResponseWriter, r *http.Request) {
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

// handleImport replaces the settings with an uploaded settings document and
// writes it to disk. The frontend reloads afterwards to re-render from the new
// state; sources take effect on the next Reload.
//
// What names a file of this computer stays as it was: the engines — a document
// from somebody else must not choose a program to run — the databases, and the
// port.
func handleImport(w http.ResponseWriter, r *http.Request) {
	var in AppSettings
	var fields map[string]json.RawMessage
	data, err := io.ReadAll(r.Body)
	if err == nil {
		err = json.Unmarshal(data, &fields)
	}
	if err == nil {
		err = json.Unmarshal(data, &in)
	}
	if err != nil {
		http.Error(w, "bad json: "+err.Error(), 400)
		return
	}
	if _, ok := fields["sources"]; !ok {
		http.Error(w, "this is not a settings file of the collector", 400)
		return
	}
	in.EnabledProtocols = adoptNewProtocols(in.EnabledProtocols, in.KnownProtocols)
	in.KnownProtocols = append([]string(nil), allProtocols...)
	settingsMu.Lock()
	in.XrayPath, in.SingboxPath = appSettings.XrayPath, appSettings.SingboxPath
	in.GeoCountryPath, in.GeoASNPath = appSettings.GeoCountryPath, appSettings.GeoASNPath
	in.WebPort = appSettings.WebPort
	appSettings = in
	settingsMu.Unlock()
	settingsSaved(w)
}

// handleOpenFolder opens the settings storage directory in the system file
// manager (Explorer on Windows) so the user can see the settings file.
func handleOpenFolder(w http.ResponseWriter, r *http.Request) {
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
	data, err := io.ReadAll(r.Body) // capped for every request (guard.go)
	if err != nil {
		writeGeoStatus(w, false, "read upload: "+err.Error())
		return
	}
	if len(data) < 100 {
		writeGeoStatus(w, false, "file is empty or too small")
		return
	}
	if _, err := ReadMMDB(data); err != nil {
		writeGeoStatus(w, false, "not a valid MaxMind database: "+err.Error())
		return
	}
	if err := os.MkdirAll(settingsDir(), 0700); err != nil {
		writeGeoStatus(w, false, "create settings dir: "+err.Error())
		return
	}
	if err := replaceFile(dest, data, 0600); err != nil {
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
	ents, srcs := liveResults()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(renamePreview(ents, srcs, queryFloat(r, "min_speed")))
}

type previewItem struct {
	OrigName string `json:"orig_name"`
	NewName  string `json:"new_name"`
	Host     string `json:"host"`
	ExitIP   string `json:"exit_ip"`
	Protocol string `json:"protocol"`
}

// renamePreview is what publishing would write, as rows of the Rename tab; srcs
// are the sources of these entries — a snapshot has its own.
func renamePreview(ents []ConfigEntry, srcs []*SourceEntry, minSpeed float64) []previewItem {
	list := namedForOutput(passedTests(ents, minSpeed, nil), srcs)
	items := make([]previewItem, len(list))
	for i, o := range list {
		items[i] = previewItem{OrigName: o.Name, NewName: o.NewName, Host: o.Host, ExitIP: o.ExitIP, Protocol: o.Protocol}
	}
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
