package main

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func portOf(l webListener) int { return l[0].Addr().(*net.TCPAddr).Port }

func TestOneJobAtATime(t *testing.T) {
	var s slot
	job, release, _ := s.take(context.Background(), "the ping test")
	if _, _, busy := s.take(context.Background(), "the fetch"); busy != "the ping test" {
		t.Fatalf("busy with %q", busy)
	}
	got := make(chan error, 1)
	go func() {
		_, free, err := s.wait(context.Background(), "Auto Run")
		if err == nil {
			free()
		}
		got <- err
	}()
	s.cancel()
	if job.Err() == nil {
		t.Error("the job was not asked to end")
	}
	release()
	if err := <-got; err != nil {
		t.Error(err)
	}
	// Waiting ends with the one who waits.
	_, release, _ = s.take(context.Background(), "the ping test")
	defer release()
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if _, _, err := s.wait(ctx, "Auto Run"); err == nil {
		t.Error("waited for somebody else's context")
	}
}

func TestForEach(t *testing.T) {
	list := make([]*ConfigEntry, 50)
	for i := range list {
		list[i] = &ConfigEntry{Index: i, mu: &sync.Mutex{}}
	}
	var n, now, most atomic.Int32
	forEach(context.Background(), list, 4, func(*ConfigEntry) {
		most.Store(max(most.Load(), now.Add(1)))
		time.Sleep(time.Millisecond)
		n.Add(1)
		now.Add(-1)
	})
	if n.Load() != 50 || most.Load() > 4 {
		t.Errorf("%d done, %d at a time", n.Load(), most.Load())
	}
	ctx, stop := context.WithCancel(context.Background())
	n.Store(0)
	forEach(ctx, list, 2, func(*ConfigEntry) { stop(); n.Add(1) })
	if n.Load() > 4 {
		t.Errorf("%d done after the stop", n.Load())
	}
}

func TestEventQueue(t *testing.T) {
	q := newEventQueue()
	row := func(i int, st PingStatus) SSEEvent {
		return SSEEvent{Type: "entry_update", Payload: ConfigEntry{Index: i, Status: st}}
	}
	q.put(row(1, PingTesting))
	q.put(row(2, PingTesting))
	q.put(row(1, PingOK))
	q.put(SSEEvent{Type: "fetch_done"})
	q.put(row(1, PingPending)) // a row of the new list
	list := q.take()
	if len(list) != 4 {
		t.Fatalf("%d events: %+v", len(list), list)
	}
	if e := list[0].Payload.(ConfigEntry); e.Index != 1 || e.Status != PingOK {
		t.Errorf("the first row: %+v", e)
	}
	if e := list[3].Payload.(ConfigEntry); e.Status != PingPending {
		t.Errorf("the new list's row: %+v", e)
	}
	if q.put(row(1, PingOK)); len(q.take()) != 1 || len(q.take()) != 0 {
		t.Error("the queue is not empty after it was taken")
	}
}

func TestAPageOpenedInTheMiddle(t *testing.T) {
	h := eventHub{pages: map[*eventQueue]struct{}{}, now: map[string]SSEEvent{}}
	for _, ev := range []string{"fetch_start", "fetch_done", "ping_start", "ping_progress"} {
		h.send(SSEEvent{Type: ev})
	}
	var names []string
	for _, ev := range h.goingOn() {
		names = append(names, ev.Type)
	}
	if got := strings.Join(names, " "); got != "ping_start ping_progress" {
		t.Errorf("told %q", got)
	}
	h.send(SSEEvent{Type: "ping_done"})
	if on := h.goingOn(); len(on) != 0 {
		t.Errorf("still told %v", on)
	}
}

// serveList puts a source with these links into the settings.
func serveList(t *testing.T, body string, wait <-chan struct{}) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wait != nil {
			select {
			case <-wait:
			case <-r.Context().Done():
			}
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	s := defaultSettings()
	s.Sources = []SourceDef{{URL: srv.URL + "/list.txt"}}
	withSettings(t, s)
	bin := app.singboxBin
	app.singboxBin = ""
	t.Cleanup(func() {
		app.singboxBin = bin
		app.mu.Lock()
		app.entries, app.sources = nil, nil
		app.mu.Unlock()
	})
}

// A stopped run of Auto Run publishes nothing, and Auto Run can be started
// again at once.
func TestAStoppedRunPublishesNothing(t *testing.T) {
	never := make(chan struct{})
	serveList(t, "", never)
	file := filepath.Join(t.TempDir(), "out.txt")
	os.WriteFile(file, []byte("the last list"), 0600)
	page := app.events.open()
	defer app.events.close(page)
	until := func(event string) {
		t.Helper()
		for end := time.After(10 * time.Second); ; {
			select {
			case <-page.ready:
				for _, ev := range page.take() {
					if ev.Type == event {
						return
					}
				}
			case <-end:
				t.Fatalf("no %s", event)
			}
		}
	}
	body := `{"interval_min":60,"save_file":true,"file_targets":[{"file":"` + strings.ReplaceAll(file, `\`, `\\`) + `"}]}`
	for range 2 {
		if w := ask(t, "POST", "/api/schedule/start", body); w.Code != 200 {
			t.Fatalf("start: %d %s", w.Code, w.Body)
		}
		until("fetch_start")
		if w := ask(t, "POST", "/api/schedule/start", body); w.Code != 409 {
			t.Errorf("a second start: %d", w.Code)
		}
		if w := ask(t, "POST", "/api/fetch", ""); w.Code != 409 || !strings.Contains(w.Body.String(), "Auto Run is running") {
			t.Errorf("a fetch meanwhile: %d %s", w.Code, w.Body)
		}
		ask(t, "POST", "/api/schedule/stop", "")
		until("sched_stopped")
	}
	if b, _ := os.ReadFile(file); string(b) != "the last list" {
		t.Errorf("the file was written over: %q", b)
	}
	app.schedMu.Lock()
	defer app.schedMu.Unlock()
	if n := len(app.schedLogs); n != 2 || !app.schedLogs[1].Stopped || app.schedLogs[1].Run != 2 {
		t.Errorf("runs: %+v", app.schedLogs)
	}
	app.schedLogs = nil
}

// A list saved by Notepad starts with a byte order mark.
func TestByteOrderMark(t *testing.T) {
	link := "trojan://pw@example.com:443#a"
	for name, body := range map[string]string{
		"plain":  "\ufeff" + link + "\n",
		"base64": "\ufeff" + base64.StdEncoding.EncodeToString([]byte(link)),
	} {
		if lines, _ := extractConfigLines(body, name); len(lines) != 1 || lines[0] != link {
			t.Errorf("%s: %q", name, lines)
		}
	}
}

func TestFetchAndExport(t *testing.T) {
	serveList(t, "trojan://pw@example.com:443#a\nvless://bad\ntrojan://pw@example.com:443#again\n", nil)
	fetchAll(context.Background())
	ents, srcs := app.results()
	if len(ents) != 2 || len(srcs) != 1 || srcs[0].Status != SrcOK || srcs[0].Fetched != 2 {
		t.Fatalf("%d entries, source %+v", len(ents), srcs[0])
	}
	// The speed of an earlier test does not carry a config that is dead now.
	ents[0].change(func(e *ConfigEntry) { e.Status, e.SpeedStatus, e.SpeedMBps = PingFailed, SpeedOK, 5 })
	if got := passedTests(snaps(ents), 1, nil); len(got) != 0 {
		t.Errorf("a dead config goes out: %+v", got)
	}
	ents[0].change(func(e *ConfigEntry) { e.Status = PingOK })
	if got := passedTests(snaps(ents), 1, nil); len(got) != 1 {
		t.Errorf("a good one does not: %+v", got)
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	runPingAll(stopped)
	if s := ents[0].snap(); s.Status != PingPending {
		t.Errorf("a ping that never began: %+v", s)
	}
}

func TestCut(t *testing.T) {
	if got := cut("ошибка сервера", 7); got != "ошибка…" {
		t.Errorf("%q", got)
	}
	if got := cut("ok", 2); got != "ok" {
		t.Errorf("%q", got)
	}
}
