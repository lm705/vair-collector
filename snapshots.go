package main

import (
	"sync"
	"time"
)

// Snapshot is an in-memory copy of a full test result (all entries + sources)
// so the user can reload it into the Stage 1 / Stage 2 / Rename tabs later.
// Snapshots are session-only (not persisted to disk) to avoid disk bloat — they
// are cleared when the program exits. The last N are kept (see currentSnapshotKeep).
type Snapshot struct {
	ID        int
	Label     string
	CreatedAt time.Time
	Total     int
	Alive     int
	SpeedOK   int
	entries   []*ConfigEntry
	sources   []*SourceEntry
}

// snapshotMeta is the client-facing summary (without the heavy entry list).
type snapshotMeta struct {
	ID        int    `json:"id"`
	Label     string `json:"label"`
	CreatedAt string `json:"created_at"`
	Total     int    `json:"total"`
	Alive     int    `json:"alive"`
	SpeedOK   int    `json:"speed_ok"`
}

var (
	snapMu    sync.Mutex
	snapshots []Snapshot
	snapSeq   int
)

func (s Snapshot) meta() snapshotMeta {
	return snapshotMeta{
		ID:        s.ID,
		Label:     s.Label,
		CreatedAt: s.CreatedAt.Format("2006-01-02 15:04:05"),
		Total:     s.Total,
		Alive:     s.Alive,
		SpeedOK:   s.SpeedOK,
	}
}

func snapshotMetas() []snapshotMeta {
	snapMu.Lock()
	defer snapMu.Unlock()
	out := make([]snapshotMeta, len(snapshots))
	for i, s := range snapshots {
		out[i] = s.meta()
	}
	return out
}

func broadcastSnapshots() {
	app.broadcast(SSEEvent{Type: "snapshots", Payload: snapshotMetas()})
}

// currentSnapshotKeep is how many snapshots to retain (default 5, clamped).
func currentSnapshotKeep() int {
	settingsMu.RLock()
	n := appSettings.SnapshotKeep
	settingsMu.RUnlock()
	if n <= 0 {
		return 5
	}
	if n > 50 {
		return 50
	}
	return n
}

// cloneEntries deep-copies entries with fresh mutexes so the copy is fully
// independent of the live set (and vice-versa).
func cloneEntries(src []*ConfigEntry) []*ConfigEntry {
	out := make([]*ConfigEntry, len(src))
	for i, e := range src {
		c := e.snap() // value copy taken under e's lock
		c.mu = new(sync.Mutex)
		out[i] = &c
	}
	return out
}

func cloneSources(src []*SourceEntry) []*SourceEntry {
	out := make([]*SourceEntry, len(src))
	for i, s := range src {
		c := *s
		out[i] = &c
	}
	return out
}

// saveSnapshot stores a copy of the current results, keeping only the last N,
// and returns the new snapshot ID (0 when there are no entries to save).
func saveSnapshot(label string) int {
	app.mu.RLock()
	ents := cloneEntries(app.entries)
	srcs := cloneSources(app.sources)
	app.mu.RUnlock()
	if len(ents) == 0 {
		return 0
	}
	var alive, speedOK int
	for _, e := range ents {
		if e.Status == PingOK {
			alive++
		}
		if e.SpeedStatus == SpeedOK && e.SpeedMBps > 0 {
			speedOK++
		}
	}
	snapMu.Lock()
	snapSeq++
	id := snapSeq
	snap := Snapshot{
		ID: id, Label: label, CreatedAt: time.Now(),
		Total: len(ents), Alive: alive, SpeedOK: speedOK,
		entries: ents, sources: srcs,
	}
	snapshots = append([]Snapshot{snap}, snapshots...) // newest first
	if keep := currentSnapshotKeep(); len(snapshots) > keep {
		snapshots = snapshots[:keep]
	}
	snapMu.Unlock()
	broadcastSnapshots()
	return id
}

// snapshotData returns deep copies of a snapshot's entries + sources for
// read-only viewing in a separate browser tab. Returns false for an unknown id.
func snapshotData(id int) ([]*ConfigEntry, []*SourceEntry, bool) {
	snapMu.Lock()
	defer snapMu.Unlock()
	for i := range snapshots {
		if snapshots[i].ID == id {
			return cloneEntries(snapshots[i].entries), cloneSources(snapshots[i].sources), true
		}
	}
	return nil, nil, false
}
