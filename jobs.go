package main

// jobs.go — one thing at a time works on the list of configs: a fetch, a ping
// test, a speed test or a run of Auto Run. A second one would test entries the
// first is replacing, or publish what the first has not finished.

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// slot is a place for one job.
type slot struct {
	mu   sync.Mutex
	name string // what is in it, "" = nothing
	stop context.CancelFunc
	over chan struct{} // closed when the job leaves
}

// running is what works on the list now; autoRun holds Auto Run from its start
// to its stop, the waiting between the runs included.
var running, autoRun slot

// take puts a job into the slot and returns its context, or the name of the job
// that is there already. release ends the context and frees the slot.
func (s *slot) take(ctx context.Context, name string) (job context.Context, release func(), busy string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.name != "" {
		return nil, nil, s.name
	}
	job, stop := context.WithCancel(ctx)
	over := make(chan struct{})
	s.name, s.stop, s.over = name, stop, over
	return job, func() {
		stop()
		s.mu.Lock()
		s.name, s.stop, s.over = "", nil, nil
		s.mu.Unlock()
		close(over)
	}, ""
}

// wait is take that waits for the job in the slot to leave.
func (s *slot) wait(ctx context.Context, name string) (context.Context, func(), error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		job, release, busy := s.take(ctx, name)
		if busy == "" {
			return job, release, nil
		}
		s.mu.Lock()
		over := s.over
		s.mu.Unlock()
		if over == nil {
			continue // left in between
		}
		select {
		case <-over:
		case <-ctx.Done():
		}
	}
}

// cancel asks the job in the slot to end.
func (s *slot) cancel() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stop != nil {
		s.stop()
	}
}

// startJob runs what the page asked for, or answers what is in the way.
func startJob(w http.ResponseWriter, name string, run func(ctx context.Context)) {
	job, release, busy := running.take(context.Background(), name)
	if busy != "" {
		http.Error(w, busy+" is running", http.StatusConflict)
		return
	}
	go func() {
		defer release()
		run(job)
	}()
	w.Write([]byte("ok"))
}

// pause waits, and reports whether it was not cut short by ctx.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// forEach calls do for every entry, so many at a time. With ctx ended the
// entries not begun are left out.
func forEach(ctx context.Context, list []*ConfigEntry, atATime int, do func(*ConfigEntry)) {
	next := make(chan *ConfigEntry)
	var wg sync.WaitGroup
	for range min(atATime, len(list)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for e := range next {
				do(e)
			}
		}()
	}
	for _, e := range list {
		if ctx.Err() != nil {
			break
		}
		select {
		case next <- e:
		case <-ctx.Done():
		}
	}
	close(next)
	wg.Wait()
}
