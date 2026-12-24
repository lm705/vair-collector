package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// Application settings (sources + testing timings), persisted to disk.
// The current* / getSources accessors read values under a mutex, so edits from
// the UI apply without a restart. Behavior is synchronized with Vair
// (see vair/settings.go).
// ─────────────────────────────────────────────────────────────────────────────

type AppSettings struct {
	Sources              []SourceDef `json:"sources"`
	PingTestURL          string      `json:"ping_test_url,omitempty"`
	SpeedTestURL         string      `json:"speed_test_url,omitempty"`
	SpeedTestURLFallback string      `json:"speed_test_url_fallback,omitempty"`
	PingTimeoutMs        int         `json:"ping_timeout_ms,omitempty"`
	WarmupTimeoutMs      int         `json:"warmup_timeout_ms,omitempty"`
	SpeedDurationSec     int         `json:"speed_duration_sec,omitempty"`
	PingConcurrency      int         `json:"ping_concurrency,omitempty"`
	SpeedConcurrency     int         `json:"speed_concurrency,omitempty"`
	// GitHub auto-publish destination + token. Empty values fall back to the
	// (empty) built-in defaults, so the published code carries no personal data.
	GithubOwner string `json:"github_owner,omitempty"`
	GithubRepo  string `json:"github_repo,omitempty"`
	GithubFile  string `json:"github_file,omitempty"`
	GithubPAT   string `json:"github_pat,omitempty"`
	// Schedule holds the Auto Run schedule settings so they survive a page reload.
	Schedule SchedConfig `json:"schedule,omitempty"`
	// SnapshotKeep is how many saved result snapshots to retain (default 5).
	SnapshotKeep int `json:"snapshot_keep,omitempty"`
	// Config renaming (GeoIP country/flag). RenameEnabled is a pointer so an unset
	// value (nil) defaults to enabled — preserving the historic always-rename
	// behavior. GeoCountryPath / GeoASNPath are user-selected MaxMind GeoLite2
	// database files; when empty the DBs are auto-detected next to the exe.
	RenameEnabled  *bool  `json:"rename_enabled,omitempty"`
	GeoCountryPath string `json:"geo_country_path,omitempty"`
	GeoASNPath     string `json:"geo_asn_path,omitempty"`
	// EnabledProtocols lists which node protocols to load + test. An empty/unset
	// list means all supported protocols are enabled (the default).
	EnabledProtocols []string `json:"enabled_protocols,omitempty"`
	// KnownProtocols is what there was to choose from when EnabledProtocols was
	// saved, so a protocol added later is told from one switched off.
	KnownProtocols []string `json:"known_protocols,omitempty"`
	// Engine binary locations, chosen by the user via the native file dialog.
	// Empty falls back to the CLI argument / auto-detected binary (app.xrayBin,
	// app.singboxBin).
	XrayPath    string `json:"xray_path,omitempty"`
	SingboxPath string `json:"singbox_path,omitempty"`
	// GithubTargets maps protocol subsets to files in the GitHub repo (e.g. only
	// VLESS → vless_alive.txt). Empty falls back to a single target using the
	// legacy GithubFile with all protocols.
	GithubTargets []PublishTarget `json:"github_targets,omitempty"`
	// WebPort is the web UI port used last time — the default offered by the
	// start-up question (port.go). 0 = the built-in 8080.
	WebPort int `json:"web_port,omitempty"`
}

// PublishTarget maps a set of protocols to an output file (a path in the GitHub
// repo, or a local filesystem path). An empty Protocols list means "all
// protocols" — every config that passed testing goes into this file.
type PublishTarget struct {
	File      string   `json:"file"`
	Protocols []string `json:"protocols,omitempty"`
	// Title is the name a client gives the subscription: written as the file's
	// first line, "# profile-title: …". Empty = no such line.
	Title string `json:"title,omitempty"`
}

// protoSetOf turns a target's protocol list into a lookup set. A nil result
// means "all protocols" (no filtering).
func protoSetOf(protos []string) map[string]bool {
	if len(protos) == 0 {
		return nil
	}
	m := make(map[string]bool, len(protos))
	for _, p := range protos {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			m[p] = true
		}
	}
	return m
}

// githubTargets returns the configured GitHub publish targets, migrating the
// legacy single-file setting into one all-protocols target when none are set.
func githubTargets() []PublishTarget {
	settingsMu.RLock()
	t := append([]PublishTarget(nil), appSettings.GithubTargets...)
	legacy := strings.TrimSpace(appSettings.GithubFile)
	settingsMu.RUnlock()
	// Keep only targets with a non-empty file.
	var out []PublishTarget
	for _, x := range t {
		if strings.TrimSpace(x.File) != "" {
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		file := legacy
		if file == "" {
			file = githubFile // "alive.txt"
		}
		return []PublishTarget{{File: file}}
	}
	return out
}

// allProtocols is the full set of supported node protocols, in display order.
var allProtocols = []string{"vless", "vmess", "trojan", "ss", "hysteria2", "hysteria", "tuic", "anytls"}

// protocolsBeforeAnyTLS is the full list of the settings files written before
// KnownProtocols was kept in them.
var protocolsBeforeAnyTLS = []string{"vless", "vmess", "trojan", "ss", "hysteria2", "tuic"}

// adoptNewProtocols switches on the protocols added since the selection was
// saved, when the selection was "everything there is": it would otherwise
// leave them off unnoticed. known is what there was to choose from then
// (KnownProtocols); a protocol the user has seen and switched off stays off.
func adoptNewProtocols(list, known []string) []string {
	if len(list) == 0 {
		return list // empty means all, new ones included
	}
	has := func(l []string, p string) bool {
		for _, x := range l {
			if strings.EqualFold(strings.TrimSpace(x), p) {
				return true
			}
		}
		return false
	}
	if len(known) == 0 {
		known = protocolsBeforeAnyTLS
		if has(list, "anytls") {
			known = append(append([]string(nil), known...), "anytls")
		}
	}
	for _, p := range known {
		if !has(list, p) {
			return list
		}
	}
	for _, p := range allProtocols {
		if !has(known, p) && !has(list, p) {
			list = append(list, p)
		}
	}
	return list
}

// cleanProtocols lowercases the input and keeps only recognised protocol names.
func cleanProtocols(in []string) []string {
	var out []string
	for _, p := range in {
		p = strings.ToLower(strings.TrimSpace(p))
		for _, known := range allProtocols {
			if p == known {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

var (
	settingsMu  sync.RWMutex
	appSettings AppSettings
)

// defaultSources returns a fresh copy of the built-in source list.
func defaultSources() []SourceDef {
	src := make([]SourceDef, len(sourceDefs))
	copy(src, sourceDefs)
	return src
}

// defaultSettings returns settings populated with the built-in defaults.
func defaultSettings() AppSettings {
	return AppSettings{
		Sources:          defaultSources(),
		PingTimeoutMs:    defaultPingTimeoutMs,
		WarmupTimeoutMs:  defaultWarmupTimeoutMs,
		SpeedDurationSec: defaultSpeedDurationSec,
		PingConcurrency:  defaultPingConcurrency,
		SpeedConcurrency: defaultSpeedConcurrency,
	}
}

// settingsDir returns the per-user storage directory: vair-collector in
// %LOCALAPPDATA% on Windows (mirrors Vair's layout), in the user's configuration
// folder elsewhere. A settings file in the working directory, where the
// collector kept it off Windows, stays in use.
func settingsDir() string {
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		return filepath.Join(d, "vair-collector")
	}
	if _, err := os.Stat(settingsFile); err == nil {
		return "."
	}
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "vair-collector")
	}
	return "."
}

const settingsFile = "vair-collector-settings.json"

// settingsPath returns the on-disk settings file inside settingsDir().
func settingsPath() string {
	return filepath.Join(settingsDir(), settingsFile)
}

// settingsUnread is why the settings file is there and could not be read at the
// start. Nothing is written over it then: it holds the sources and the token.
var settingsUnread error

// loadSettings reads settings from disk; without a file the built-in defaults
// are used. A damaged file is kept under another name and the defaults are used.
// Numeric zero values are tolerated — the current* accessors substitute
// defaults/clamps at read time.
func loadSettings() {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	appSettings = defaultSettings()
	appSettings.KnownProtocols = append([]string(nil), allProtocols...)
	settingsUnread = nil
	path := settingsPath()
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		settingsUnread = err
		fmt.Fprintf(os.Stderr, "⚠  the settings could not be read, and nothing will be written over them: %v\n", err)
		return
	}
	var loaded AppSettings
	if err := json.Unmarshal(data, &loaded); err != nil {
		aside := strings.TrimSuffix(path, ".json") + "-damaged-" + time.Now().Format("20060102-150405") + ".json"
		if e := os.Rename(path, aside); e != nil {
			settingsUnread = err
			aside = path
		}
		fmt.Fprintf(os.Stderr, "⚠  the settings file is damaged (%v) — starting with the defaults; the file is kept: %s\n", err, aside)
		return
	}
	appSettings = loaded
	appSettings.EnabledProtocols = adoptNewProtocols(appSettings.EnabledProtocols, appSettings.KnownProtocols)
	appSettings.KnownProtocols = append([]string(nil), allProtocols...)
	if len(appSettings.Sources) == 0 {
		appSettings.Sources = defaultSources()
	}
}

// settingsFileMu keeps two saves from sharing one temporary file, and an older
// state from being written after a newer one.
var settingsFileMu sync.Mutex

// saveSettings writes the current settings to disk (pretty-printed), creating
// the storage directory if needed.
func saveSettings() error {
	settingsFileMu.Lock()
	defer settingsFileMu.Unlock()
	settingsMu.RLock()
	unread := settingsUnread
	data, err := json.MarshalIndent(appSettings, "", "  ")
	settingsMu.RUnlock()
	if unread != nil {
		return fmt.Errorf("the settings file could not be read at the start (%w)", unread)
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(settingsDir(), 0700); err != nil {
		return err
	}
	return replaceFile(settingsPath(), data, 0600)
}

// keepSettings is saveSettings for a change nobody waits for an answer about.
func keepSettings() {
	if err := saveSettings(); err != nil {
		fmt.Fprintf(os.Stderr, "⚠  the settings were not saved: %v\n", err)
	}
}

// replaceFile puts a file in place whole: written next to it, then renamed, so
// that a full disk or a program that ends meanwhile leaves the old one.
func replaceFile(path string, data []byte, perm fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), perm)
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// ─────────────────────────────── accessors ───────────────────────────────────

func currentPingURL() string {
	settingsMu.RLock()
	u := strings.TrimSpace(appSettings.PingTestURL)
	settingsMu.RUnlock()
	if u == "" {
		return pingTestURLDefault
	}
	return u
}

func currentSpeedURL() string {
	settingsMu.RLock()
	u := strings.TrimSpace(appSettings.SpeedTestURL)
	settingsMu.RUnlock()
	if u == "" {
		return speedTestURLDefault
	}
	return u
}

// currentSpeedFallbackURL distinguishes three cases: "__none" → disabled (""),
// "" / unset → the CacheFly default (on by default), anything else → custom.
func currentSpeedFallbackURL() string {
	settingsMu.RLock()
	u := strings.TrimSpace(appSettings.SpeedTestURLFallback)
	settingsMu.RUnlock()
	switch u {
	case "__none":
		return ""
	case "":
		return speedFallbackDefaultURL
	}
	return u
}

func currentPingTimeout() time.Duration {
	settingsMu.RLock()
	ms := appSettings.PingTimeoutMs
	settingsMu.RUnlock()
	if ms < minPingTimeoutMs || ms > maxPingTimeoutMs {
		ms = defaultPingTimeoutMs
	}
	return time.Duration(ms) * time.Millisecond
}

func currentWarmupTimeout() time.Duration {
	settingsMu.RLock()
	ms := appSettings.WarmupTimeoutMs
	settingsMu.RUnlock()
	if ms < minWarmupTimeoutMs || ms > maxWarmupTimeoutMs {
		ms = defaultWarmupTimeoutMs
	}
	return time.Duration(ms) * time.Millisecond
}

func currentSpeedDuration() time.Duration {
	settingsMu.RLock()
	s := appSettings.SpeedDurationSec
	settingsMu.RUnlock()
	if s < minSpeedDurationSec || s > maxSpeedDurationSec {
		s = defaultSpeedDurationSec
	}
	return time.Duration(s) * time.Second
}

func currentPingConcurrency() int {
	settingsMu.RLock()
	n := appSettings.PingConcurrency
	settingsMu.RUnlock()
	if n <= 0 {
		return defaultPingConcurrency
	}
	if n > maxPingConcurrency {
		return maxPingConcurrency
	}
	return n
}

func currentSpeedConcurrency() int {
	settingsMu.RLock()
	n := appSettings.SpeedConcurrency
	settingsMu.RUnlock()
	if n <= 0 {
		return defaultSpeedConcurrency
	}
	if n > maxSpeedConcurrency {
		return maxSpeedConcurrency
	}
	return n
}

// GitHub auto-publish accessors. Each returns the user's configured value, or
// the built-in default (empty, except for the generic file name) when unset.

func currentGithubOwner() string {
	settingsMu.RLock()
	v := strings.TrimSpace(appSettings.GithubOwner)
	settingsMu.RUnlock()
	if v == "" {
		return githubOwner
	}
	return v
}

func currentGithubRepo() string {
	settingsMu.RLock()
	v := strings.TrimSpace(appSettings.GithubRepo)
	settingsMu.RUnlock()
	if v == "" {
		return githubRepo
	}
	return v
}

func currentGithubFile() string {
	settingsMu.RLock()
	v := strings.TrimSpace(appSettings.GithubFile)
	settingsMu.RUnlock()
	if v == "" {
		return githubFile
	}
	return v
}

func currentGithubPAT() string {
	settingsMu.RLock()
	t := strings.TrimSpace(appSettings.GithubPAT)
	settingsMu.RUnlock()
	if t == "" {
		return githubPAT
	}
	return t
}

// currentSchedule returns the persisted Auto Run schedule settings.
func currentSchedule() SchedConfig {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return appSettings.Schedule
}

// renameEnabled reports whether GeoIP config renaming is turned on. An unset
// value (nil) defaults to true, preserving the historic always-rename behavior.
func renameEnabled() bool {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	if appSettings.RenameEnabled == nil {
		return true
	}
	return *appSettings.RenameEnabled
}

// currentGeoCountryPath returns the user-selected Country MMDB path ("" = auto).
func currentGeoCountryPath() string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return strings.TrimSpace(appSettings.GeoCountryPath)
}

// currentGeoASNPath returns the user-selected ASN MMDB path ("" = auto).
func currentGeoASNPath() string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return strings.TrimSpace(appSettings.GeoASNPath)
}

// enabledProtocols returns the user's protocol selection (a copy). An empty
// result means "all" — callers should treat it via enabledProtocolsSet.
func enabledProtocols() []string {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	return append([]string(nil), appSettings.EnabledProtocols...)
}

// enabledProtocolsSet returns the set of protocols enabled for loading + testing.
// An unset/empty selection means every supported protocol is enabled.
func enabledProtocolsSet() map[string]bool {
	list := enabledProtocols()
	set := make(map[string]bool, len(allProtocols))
	if len(list) == 0 {
		for _, p := range allProtocols {
			set[p] = true
		}
		return set
	}
	for _, p := range list {
		set[strings.ToLower(strings.TrimSpace(p))] = true
	}
	return set
}

// engineFile makes the path of a file that is there absolute. Go does not start
// a program named without a folder when it is found only in the current one, so
// "vair-collector.exe xray.exe" found the engine and then could not run it. A
// name that is not a file here ("xray", looked up on PATH) stays as it is.
func engineFile(bin string) string {
	if st, err := os.Stat(bin); err != nil || st.IsDir() {
		return bin
	}
	if abs, err := filepath.Abs(bin); err == nil {
		return abs
	}
	return bin
}

// currentXrayBin returns the effective xray binary: the user-selected path, or
// the startup CLI arg / auto-detected binary.
func currentXrayBin() string {
	settingsMu.RLock()
	p := strings.TrimSpace(appSettings.XrayPath)
	settingsMu.RUnlock()
	if p != "" {
		return engineFile(p)
	}
	return app.xrayBin
}

// currentSingboxBin returns the effective sing-box binary: the user-selected
// path, or the startup CLI arg / auto-detected binary ("" if none).
func currentSingboxBin() string {
	settingsMu.RLock()
	p := strings.TrimSpace(appSettings.SingboxPath)
	settingsMu.RUnlock()
	if p != "" {
		return engineFile(p)
	}
	return app.singboxBin
}

// setEnginePath persists the path to an engine binary ("xray" or "singbox").
// An empty path clears the override (falls back to the startup binary).
func setEnginePath(kind, path string) {
	path = strings.TrimSpace(path)
	settingsMu.Lock()
	switch kind {
	case "xray":
		appSettings.XrayPath = path
	case "singbox":
		appSettings.SingboxPath = path
	}
	settingsMu.Unlock()
	keepSettings()
}

// setGeoPath persists the path to a MaxMind database of the given kind
// ("country" or "asn"). An empty path clears the selection.
func setGeoPath(kind, path string) {
	path = strings.TrimSpace(path)
	settingsMu.Lock()
	switch kind {
	case "country":
		appSettings.GeoCountryPath = path
	case "asn":
		appSettings.GeoASNPath = path
	}
	settingsMu.Unlock()
	keepSettings()
}

// getSources returns a copy of the active source list.
func getSources() []SourceDef {
	settingsMu.RLock()
	defer settingsMu.RUnlock()
	out := make([]SourceDef, len(appSettings.Sources))
	copy(out, appSettings.Sources)
	return out
}
