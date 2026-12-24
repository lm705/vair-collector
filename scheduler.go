package main

import (
	"context"
	"fmt"
	"strings"
	"time"
)

type SchedConfig struct {
	IntervalMin   int     `json:"interval_min"`   // interval between runs, minutes
	DelayMin      int     `json:"delay_min"`      // initial delay, minutes
	ParallelTimer bool    `json:"parallel_timer"` // true = timer runs in parallel with the test
	PublishGithub bool    `json:"publish_github"` // true = publish results to GitHub
	MinSpeedMBps  float64 `json:"min_speed_mbps"` // minimum speed to publish (0 = all PingOK)
	SaveFile      bool    `json:"save_file"`      // true = save results to a local file
	SaveFilePath  string  `json:"save_file_path"` // legacy single local file (migrated to FileTargets)
	// FileTargets maps protocol subsets to local files (e.g. only Trojan+SS →
	// trojan_ss.txt). Empty falls back to SaveFilePath with all protocols.
	FileTargets []PublishTarget `json:"file_targets,omitempty"`
	// FileMinSpeedMBps is the minimum speed to save to local files. A nil pointer
	// (unset) falls back to MinSpeedMBps (the GitHub/global speed), so the
	// local-file speed can be configured independently of GitHub's.
	FileMinSpeedMBps *float64 `json:"file_min_speed_mbps,omitempty"`
}

// fileMinSpeed returns the effective minimum speed for local-file saves,
// falling back to the GitHub/global speed when not set independently.
func fileMinSpeed(cfg SchedConfig) float64 {
	if cfg.FileMinSpeedMBps != nil {
		return *cfg.FileMinSpeedMBps
	}
	return cfg.MinSpeedMBps
}

// localFileTargets returns the configured local save targets, migrating the
// legacy single SaveFilePath into one all-protocols target when none are set.
func localFileTargets(cfg SchedConfig) []PublishTarget {
	var out []PublishTarget
	for _, t := range cfg.FileTargets {
		if strings.TrimSpace(t.File) != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		if p := strings.TrimSpace(cfg.SaveFilePath); p != "" {
			return []PublishTarget{{File: p}}
		}
		return nil
	}
	return out
}

// SchedRunLog is the summary of one automatic run.
type SchedRunLog struct {
	Run       int       `json:"run"`
	StartedAt time.Time `json:"started_at"`
	ElapsedMs int64     `json:"elapsed_ms"`
	// Stage 1
	P1Total  int   `json:"p1_total"`
	P1Alive  int   `json:"p1_alive"`
	P1Failed int   `json:"p1_failed"`
	P1AvgMs  int64 `json:"p1_avg_ms"`
	P1BestMs int64 `json:"p1_best_ms"`
	// Stage 2
	P2Cand     int     `json:"p2_cand"`
	P2OK       int     `json:"p2_ok"`
	P2Failed   int     `json:"p2_failed"`
	P2BestMBps float64 `json:"p2_best_mbps"`
	P2AvgMBps  float64 `json:"p2_avg_mbps"`
	// GitHub publish
	GithubPublished int     `json:"github_published"`
	GithubErr       string  `json:"github_err,omitempty"`
	GithubMinSpeed  float64 `json:"github_min_speed"` // the speed filter that was used
	// SnapshotID is the saved-result snapshot for this run (0 if none / trimmed).
	SnapshotID int `json:"snapshot_id,omitempty"`
	// Save to local file
	FileSaved int    `json:"file_saved"`
	FileErr   string `json:"file_err,omitempty"`
	// Stopped: the run was stopped before its end, and nothing went out.
	Stopped bool `json:"stopped,omitempty"`
}

// ─────────────────────────────────────────────────────────────────────────────
// Stage 3: automatic schedule (Fetch -> Ping -> Speed, repeating)
// ─────────────────────────────────────────────────────────────────────────────

func collectSchedLog(runNum int, runStart time.Time) SchedRunLog {
	ents, _ := app.results()

	log := SchedRunLog{
		Run:       runNum,
		StartedAt: runStart,
		ElapsedMs: time.Since(runStart).Milliseconds(),
		P1BestMs:  -1,
	}
	var p1Sum int64
	var p2Sum float64

	for _, e := range ents {
		s := e.snap()
		if s.Status == PingOK || s.Status == PingFailed {
			log.P1Total++
		}
		if s.Status == PingOK {
			log.P1Alive++
			p1Sum += s.Delay
			if log.P1BestMs < 0 || s.Delay < log.P1BestMs {
				log.P1BestMs = s.Delay
			}
		} else if s.Status == PingFailed {
			log.P1Failed++
		}
		if s.Status == PingOK {
			ss := s.SpeedStatus
			if ss == SpeedOK || ss == SpeedFailed || ss == SpeedSkipped {
				log.P2Cand++
			}
			if ss == SpeedOK && s.SpeedMBps > 0 {
				log.P2OK++
				p2Sum += s.SpeedMBps
				if s.SpeedMBps > log.P2BestMBps {
					log.P2BestMBps = s.SpeedMBps
				}
			}
			if ss == SpeedFailed || ss == SpeedSkipped {
				log.P2Failed++
			}
		}
	}
	if log.P1Alive > 0 {
		log.P1AvgMs = p1Sum / int64(log.P1Alive)
	}
	if log.P2OK > 0 {
		log.P2AvgMBps = p2Sum / float64(log.P2OK)
	}
	return log
}

// runAutoRun is Auto Run from its start to its stop.
//
// ParallelTimer=false (sequential): test -> pause intervalMin -> test -> ...
// ParallelTimer=true  (parallel):   the interval counts from the start of a run;
//
//	if the test took less than intervalMin, wait the remainder;
//	if it took longer, start the next run immediately.
func runAutoRun(ctx context.Context, cfg SchedConfig) {
	tell := func(t string, v interface{}) { app.broadcast(SSEEvent{Type: t, Payload: v}) }
	tell("sched_running", true)
	interval := time.Duration(cfg.IntervalMin) * time.Minute

	if !countdown(ctx, time.Now().Add(time.Duration(cfg.DelayMin)*time.Minute), map[string]interface{}{"phase": "delay"}) {
		return
	}
	// Continue run numbering from the last logged run, so stopping and starting
	// Auto Run again does not restart the counter at 1.
	run := 0
	app.schedMu.Lock()
	if n := len(app.schedLogs); n > 0 {
		run = app.schedLogs[n-1].Run
	}
	app.schedMu.Unlock()
	for {
		run++
		start := time.Now()
		tell("sched_run_start", map[string]interface{}{"run": run, "started_at": start.Format("2006-01-02 15:04:05")})
		// A test started by hand between the runs is let finish.
		tell("sched_phase", map[string]interface{}{"run": run, "phase": "queue"})
		job, release, err := running.wait(ctx, "Auto Run")
		if err != nil {
			return
		}
		wait := map[string]interface{}{"phase": "wait", "interval_min": cfg.IntervalMin, "run": run}
		next := start.Add(interval)
		shown := make(chan struct{})
		go func() {
			defer close(shown)
			if cfg.ParallelTimer { // the time left is shown while the test runs, too
				countdown(job, next, map[string]interface{}{"phase": "parallel_wait", "interval_min": cfg.IntervalMin, "run": run})
			}
		}()
		autoRunOnce(job, cfg, run, start, tell)
		release()
		<-shown
		if cfg.ParallelTimer {
			wait["phase"] = "parallel_wait"
			tell("sched_phase", map[string]interface{}{"run": run, "phase": "parallel_settling"})
		} else {
			next = time.Now().Add(interval)
		}
		if !countdown(ctx, next, wait) {
			return
		}
	}
}

// countdown waits for a moment and tells the pages what is left; false when it
// was cut short.
func countdown(ctx context.Context, until time.Time, about map[string]interface{}) bool {
	for {
		left := time.Until(until)
		if left <= 0 {
			return ctx.Err() == nil
		}
		now := map[string]interface{}{"remaining_sec": int(left.Round(time.Second).Seconds())}
		for k, v := range about {
			now[k] = v
		}
		app.broadcast(SSEEvent{Type: "sched_countdown", Payload: now})
		if !pause(ctx, min(left, 15*time.Second)) {
			return false
		}
	}
}

// autoRunOnce is one run: fetch, ping, speed, and then the results go out. A
// run that was stopped publishes nothing: what it has is a part of the list,
// and it would take the place of a whole one.
func autoRunOnce(ctx context.Context, cfg SchedConfig, run int, start time.Time, tell func(string, interface{})) {
	phase := func(name string) { tell("sched_phase", map[string]interface{}{"run": run, "phase": name}) }
	for _, stage := range []struct {
		name string
		do   func(context.Context)
	}{{"fetch", fetchAll}, {"ping", runPingAll}, {"speed", runSpeedAll}} {
		phase(stage.name)
		stage.do(ctx)
		if ctx.Err() != nil {
			break
		}
	}

	var out SchedRunLog
	now := func() string { return time.Now().Format("2006-01-02 15:04:05") }
	if ctx.Err() == nil && cfg.PublishGithub {
		phase("github")
		n, err := publishToGithub(ctx, cfg.MinSpeedMBps)
		out.GithubPublished = n // record partial success even if some files failed
		if err != nil {
			out.GithubErr = err.Error()
			fmt.Printf("⚠  [%s] GitHub publish error: %v\n", now(), err)
		}
		if n > 0 {
			fmt.Printf("✅  [%s] GitHub: published %d configs (min speed: %.1f MB/s)\n", now(), n, cfg.MinSpeedMBps)
		}
	}
	if targets := localFileTargets(cfg); ctx.Err() == nil && cfg.SaveFile && len(targets) > 0 {
		phase("file")
		n, err := saveConfigsToFile(targets, fileMinSpeed(cfg))
		out.FileSaved = n
		if err != nil {
			out.FileErr = err.Error()
			fmt.Printf("⚠  [%s] Save-to-file error: %v\n", now(), err)
		}
		if n > 0 {
			fmt.Printf("✅  [%s] Saved %d configs to %d file(s)\n", now(), n, len(targets))
		}
	}

	entry := collectSchedLog(run, start)
	entry.GithubPublished, entry.GithubErr, entry.GithubMinSpeed = out.GithubPublished, out.GithubErr, cfg.MinSpeedMBps
	entry.FileSaved, entry.FileErr = out.FileSaved, out.FileErr
	entry.Stopped = ctx.Err() != nil
	// Snapshot this run's full results so it can be reviewed later (View on
	// the run card opens it in a new tab). Keeps the last N; session-only.
	entry.SnapshotID = saveSnapshot(fmt.Sprintf("Run #%d · %s", run, start.Format("15:04:05")))
	app.schedMu.Lock()
	app.schedLogs = append(app.schedLogs, entry)
	app.schedMu.Unlock()
	tell("sched_run_done", entry)
}
