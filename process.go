package main

import (
	"fmt"
	"os"
	"sync"
)

// ─────────────────────────────────────────────────────────────────────────────
// Tracker of xray processes — prevents zombies when the program exits.
// ─────────────────────────────────────────────────────────────────────────────

var procTracker = struct {
	mu    sync.Mutex
	procs map[int]*os.Process
}{procs: make(map[int]*os.Process)}

func trackProc(p *os.Process) {
	if p == nil {
		return
	}
	procTracker.mu.Lock()
	procTracker.procs[p.Pid] = p
	procTracker.mu.Unlock()
}

func untrackProc(p *os.Process) {
	if p == nil {
		return
	}
	procTracker.mu.Lock()
	delete(procTracker.procs, p.Pid)
	procTracker.mu.Unlock()
}

// killAllTrackedProcs terminates all registered xray processes.
// Called on SIGINT/SIGTERM so no zombies are left behind in Task Manager.
func killAllTrackedProcs() {
	procTracker.mu.Lock()
	defer procTracker.mu.Unlock()
	for pid, p := range procTracker.procs {
		_ = p.Kill()
		fmt.Printf("  killed xray pid=%d\n", pid)
		delete(procTracker.procs, pid)
	}
}
