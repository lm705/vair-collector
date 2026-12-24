package main

// events.go — what the open pages are told as it happens (/api/stream).

import (
	"strconv"
	"sync"
)

type SSEEvent struct {
	Type    string      `json:"type"`
	Payload interface{} `json:"payload"`
}

// supersedes is the key of an event that a later one of the same key makes
// useless: the state of one row, a counter. "" for one that has to be told.
func (ev SSEEvent) supersedes() string {
	switch p := ev.Payload.(type) {
	case ConfigEntry:
		return "entry " + strconv.Itoa(p.Index)
	case SourceEntry:
		return "source " + strconv.Itoa(p.Index)
	}
	switch ev.Type {
	case "ping_progress", "speed_progress", "sched_countdown":
		return ev.Type
	}
	return ""
}

// eventQueue is what one open page has still to be sent. Nothing is dropped: a
// page that lags behind gets the last state of a row instead of every state it
// went through, so the queue is not longer than the list.
type eventQueue struct {
	mu    sync.Mutex
	list  []SSEEvent
	at    map[string]int // where in the list the state of a row waits
	ready chan struct{}  // has a value when there is something to take
}

func newEventQueue() *eventQueue {
	return &eventQueue{at: map[string]int{}, ready: make(chan struct{}, 1)}
}

func (q *eventQueue) put(ev SSEEvent) {
	q.mu.Lock()
	key := ev.supersedes()
	i, waits := q.at[key]
	switch {
	case key == "":
		// Rows before it and after it are not the same ones (a new list).
		clear(q.at)
		q.list = append(q.list, ev)
	case waits:
		q.list[i] = ev
	default:
		q.at[key] = len(q.list)
		q.list = append(q.list, ev)
	}
	q.mu.Unlock()
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

func (q *eventQueue) take() []SSEEvent {
	q.mu.Lock()
	defer q.mu.Unlock()
	list := q.list
	q.list = nil
	clear(q.at)
	return list
}

// lasting are the events that describe what goes on until another one ends it,
// in the order a page opened in the middle of it has to be told them.
var lasting = []struct{ event, endedBy string }{
	{"fetch_start", "fetch_done"},
	{"ping_start", "ping_done"},
	{"ping_progress", "ping_done"},
	{"speed_start", "speed_done"},
	{"speed_progress", "speed_done"},
	{"sched_running", "sched_stopped"},
	{"sched_run_start", "sched_stopped"},
	{"sched_phase", "sched_stopped"},
	{"sched_countdown", "sched_stopped"},
}

// eventHub hands the events to the open pages.
type eventHub struct {
	mu    sync.Mutex
	pages map[*eventQueue]struct{}
	now   map[string]SSEEvent // the lasting events in force, by type
}

func (h *eventHub) send(ev SSEEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, l := range lasting {
		if ev.Type == l.endedBy {
			delete(h.now, l.event)
		}
		if ev.Type == l.event {
			h.now[l.event] = ev
		}
	}
	for q := range h.pages {
		q.put(ev)
	}
}

func (h *eventHub) open() *eventQueue {
	q := newEventQueue()
	h.mu.Lock()
	h.pages[q] = struct{}{}
	h.mu.Unlock()
	return q
}

func (h *eventHub) close(q *eventQueue) {
	h.mu.Lock()
	delete(h.pages, q)
	h.mu.Unlock()
}

// goingOn is what a page opened now has missed the start of.
func (h *eventHub) goingOn() []SSEEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []SSEEvent
	for _, l := range lasting {
		if ev, ok := h.now[l.event]; ok {
			out = append(out, ev)
		}
	}
	return out
}
