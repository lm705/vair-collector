package main

import (
	"sync"
	"time"
)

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

type SSEEvent struct {
	Type    string      `json:"type"`
	Payload interface{} `json:"payload"`
}

type AppState struct {
	mu           sync.RWMutex
	sources      []*SourceEntry
	entries      []*ConfigEntry
	xrayBin      string
	singboxBin   string // optional; enables Hysteria2 / TUIC (and plugin-SS)
	clients      map[chan SSEEvent]struct{}
	clientMu     sync.Mutex
	pingRunning  int32
	pingStop     int32 // 1 = ping stop requested
	fetchRunning int32
	speedRunning int32
	speedStop    int32 // 1 = speed-test stop requested
	// cancelMu guards pingCancel/speedCancel — channels closed on Stop
	// to abort a test instantly (mid-flight), not only between configs.
	cancelMu     sync.Mutex
	pingCancel   chan struct{}
	speedCancel  chan struct{}
	schedRunning int32
	schedStop    int32 // 1 = auto-run stop requested
	schedLogs    []SchedRunLog
	schedMu      sync.Mutex
	startedAt    time.Time
}

var app = &AppState{
	clients: make(map[chan SSEEvent]struct{}),
}

func (a *AppState) broadcast(ev SSEEvent) {
	a.clientMu.Lock()
	defer a.clientMu.Unlock()
	for ch := range a.clients {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (a *AppState) addClient(ch chan SSEEvent) {
	a.clientMu.Lock()
	a.clients[ch] = struct{}{}
	a.clientMu.Unlock()
}
func (a *AppState) removeClient(ch chan SSEEvent) {
	a.clientMu.Lock()
	delete(a.clients, ch)
	a.clientMu.Unlock()
}

// resetPingCancel creates a fresh cancel channel for a new ping run and returns
// it. Closing this channel (via signalPingStop) aborts in-flight ping requests.
func (a *AppState) resetPingCancel() <-chan struct{} {
	a.cancelMu.Lock()
	defer a.cancelMu.Unlock()
	a.pingCancel = make(chan struct{})
	return a.pingCancel
}

// signalPingStop closes the current ping cancel channel exactly once.
func (a *AppState) signalPingStop() {
	a.cancelMu.Lock()
	defer a.cancelMu.Unlock()
	if a.pingCancel != nil {
		close(a.pingCancel)
		a.pingCancel = nil
	}
}

func (a *AppState) resetSpeedCancel() <-chan struct{} {
	a.cancelMu.Lock()
	defer a.cancelMu.Unlock()
	a.speedCancel = make(chan struct{})
	return a.speedCancel
}

func (a *AppState) signalSpeedStop() {
	a.cancelMu.Lock()
	defer a.cancelMu.Unlock()
	if a.speedCancel != nil {
		close(a.speedCancel)
		a.speedCancel = nil
	}
}
