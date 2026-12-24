package main

import "sync"

// ─────────────────────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────────────────────

type SrcStatus string

const (
	SrcPending  SrcStatus = "pending"
	SrcFetching SrcStatus = "fetching"
	SrcOK       SrcStatus = "ok"
	SrcEmpty    SrcStatus = "empty"
	SrcFailed   SrcStatus = "failed"
)

type SourceEntry struct {
	Index   int       `json:"index"`
	URL     string    `json:"url"`
	Repo    string    `json:"repo"`
	File    string    `json:"file"`
	Group   string    `json:"group"`
	Status  SrcStatus `json:"status"`
	Fetched int       `json:"fetched"`
	IsB64   bool      `json:"is_b64"`
	ErrMsg  string    `json:"err,omitempty"`
}

type PingStatus string

const (
	PingPending PingStatus = "pending"
	PingTesting PingStatus = "testing"
	PingOK      PingStatus = "ok"
	PingFailed  PingStatus = "failed"
)

type SpeedStatus string

const (
	SpeedNone    SpeedStatus = ""        // stage 2 has not started yet
	SpeedPending SpeedStatus = "pending" // waiting in the queue
	SpeedReping  SpeedStatus = "reping"  // re-ping before the speed test
	SpeedTesting SpeedStatus = "testing" // downloading
	SpeedOK      SpeedStatus = "ok"      // success
	SpeedFailed  SpeedStatus = "failed"  // error
	SpeedSkipped SpeedStatus = "skipped" // skipped (re-ping failed)
)

type ConfigEntry struct {
	// mu is a pointer so value snapshots (snap) can be copied/returned/ranged
	// without copying the lock itself (keeps `go vet` clean). Snapshots are
	// read-only and never lock, so sharing the pointer is safe.
	mu       *sync.Mutex
	Index    int    `json:"index"`
	Raw      string `json:"raw"`
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // vless / vmess / trojan / ss / hysteria2 / tuic
	Network  string `json:"network"`
	Security string `json:"security"`
	SrcIdx   int    `json:"src_idx"`
	SrcRepo  string `json:"src_repo"`
	SrcGroup string `json:"src_group"`

	// Stage 1: ping
	Status  PingStatus `json:"status"`
	Delay   int64      `json:"delay"` // ms, -1 = no result
	PingErr string     `json:"ping_err,omitempty"`
	ExitIP  string     `json:"exit_ip,omitempty"` // real exit IP (resolved during ping)

	// Stage 2: re-ping + speed
	SpeedStatus SpeedStatus `json:"speed_status"`
	SpeedDelay  int64       `json:"speed_delay"` // re-ping ms, -1 = none
	SpeedMBps   float64     `json:"speed_mbps"`  // final speed in MB/s
	SpeedLive   float64     `json:"speed_live"`  // live speed during download
	SpeedErr    string      `json:"speed_err,omitempty"`
}

func (e *ConfigEntry) snap() ConfigEntry {
	e.mu.Lock()
	defer e.mu.Unlock()
	return *e
}

// change updates a row and shows it on the open pages.
func (e *ConfigEntry) change(f func(e *ConfigEntry)) {
	e.mu.Lock()
	f(e)
	now := *e
	e.mu.Unlock()
	app.broadcast(SSEEvent{Type: "entry_update", Payload: now})
}

type AppState struct {
	mu sync.RWMutex
	// The entries behind the pointers change under their own lock; a source is
	// replaced, never changed.
	sources []*SourceEntry
	entries []*ConfigEntry

	xrayBin    string
	singboxBin string // optional; enables Hysteria2 / TUIC (and plugin-SS)

	events eventHub

	schedMu   sync.Mutex
	schedLogs []SchedRunLog
}

var app = &AppState{
	events: eventHub{pages: map[*eventQueue]struct{}{}, now: map[string]SSEEvent{}},
}

func (a *AppState) broadcast(ev SSEEvent) { a.events.send(ev) }

// results is the current list and its sources.
func (a *AppState) results() ([]*ConfigEntry, []*SourceEntry) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]*ConfigEntry(nil), a.entries...), append([]*SourceEntry(nil), a.sources...)
}

// snaps are copies of the entries as they are now.
func snaps(ents []*ConfigEntry) []ConfigEntry {
	out := make([]ConfigEntry, len(ents))
	for i, e := range ents {
		out[i] = e.snap()
	}
	return out
}
