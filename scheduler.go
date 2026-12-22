package main

import (
	"fmt"
	"strings"
	"sync/atomic"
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
}

// ─────────────────────────────────────────────────────────────────────────────
// Stage 3: automatic schedule (Fetch -> Ping -> Speed, repeating)
// ─────────────────────────────────────────────────────────────────────────────

func collectSchedLog(runNum int, runStart time.Time) SchedRunLog {
	app.mu.RLock()
	ents := make([]*ConfigEntry, len(app.entries))
	copy(ents, app.entries)
	app.mu.RUnlock()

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
			if ss == SpeedOK || ss == SpeedFailed || ss == SpeedSkipped || ss == SpeedReping || ss == SpeedTesting {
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

// runScheduleLoop is the main auto-testing loop.
//
// ParallelTimer=false (sequential): test -> pause intervalMin -> test -> ...
// ParallelTimer=true  (parallel):   the test and the pause run together;
//
//	if the test took less than intervalMin, wait the remainder;
//	if it took longer, start the next run immediately.
func runScheduleLoop(cfg SchedConfig) {
	if !atomic.CompareAndSwapInt32(&app.schedRunning, 0, 1) {
		return
	}
	defer atomic.StoreInt32(&app.schedRunning, 0)
	atomic.StoreInt32(&app.schedStop, 0)

	broadcast := func(t string, v interface{}) {
		app.broadcast(SSEEvent{Type: t, Payload: v})
	}
	stopped := func() bool { return atomic.LoadInt32(&app.schedStop) == 1 }

	// Initial delay
	for i := 0; i < cfg.DelayMin*60; i++ {
		if stopped() {
			broadcast("sched_stopped", nil)
			return
		}
		if i%15 == 0 {
			broadcast("sched_countdown", map[string]interface{}{
				"phase": "delay", "remaining_sec": cfg.DelayMin*60 - i,
			})
		}
		time.Sleep(time.Second)
	}

	// Continue run numbering from the last logged run, so stopping and starting
	// Auto Run again does not restart the counter at 1.
	runNum := 0
	app.schedMu.Lock()
	if n := len(app.schedLogs); n > 0 {
		runNum = app.schedLogs[n-1].Run
	}
	app.schedMu.Unlock()
	for {
		if stopped() {
			break
		}
		runNum++
		runStart := time.Now()
		broadcast("sched_run_start", map[string]interface{}{
			"run": runNum, "started_at": runStart.Format("2006-01-02 15:04:05"),
		})

		// ── Parallel-timer mode: start the timer in the background ─────────
		timerDone := make(chan struct{})
		var timerStarted time.Time
		if cfg.ParallelTimer {
			timerStarted = time.Now()
			go func() {
				defer close(timerDone)
				total := cfg.IntervalMin * 60
				for i := 0; i < total; i++ {
					if stopped() {
						return
					}
					if i%15 == 0 {
						broadcast("sched_countdown", map[string]interface{}{
							"phase": "parallel_wait", "remaining_sec": total - i,
							"interval_min": cfg.IntervalMin, "run": runNum,
						})
					}
					time.Sleep(time.Second)
				}
			}()
		}

		// ── Stage 1: fetch sources + ping ──────────────────────────
		broadcast("sched_phase", map[string]interface{}{"run": runNum, "phase": "fetch"})
		fetchAll()

		if stopped() {
			if cfg.ParallelTimer {
				<-timerDone
			}
			break
		}

		broadcast("sched_phase", map[string]interface{}{"run": runNum, "phase": "ping"})
		runPingAll()

		if stopped() {
			if cfg.ParallelTimer {
				<-timerDone
			}
			break
		}

		// ── Stage 2: speed ─────────────────────────────────────────────
		broadcast("sched_phase", map[string]interface{}{"run": runNum, "phase": "speed"})
		runSpeedAll()

		// ── GitHub publish ────────────────────────────────────────────────
		var ghPublished int
		var ghErr string
		if cfg.PublishGithub {
			broadcast("sched_phase", map[string]interface{}{"run": runNum, "phase": "github"})
			n, err := publishToGithub(cfg.MinSpeedMBps)
			ghPublished = n // record partial success even if some files failed
			if err != nil {
				ghErr = err.Error()
				fmt.Printf("⚠  [%s] GitHub publish error: %v\n", time.Now().Format("2006-01-02 15:04:05"), err)
			}
			if n > 0 {
				fmt.Printf("✅  [%s] GitHub: published %d configs (min speed: %.1f MB/s)\n", time.Now().Format("2006-01-02 15:04:05"), n, cfg.MinSpeedMBps)
			}
		}

		// ── Save to local file(s) ──────────────────────────────────────────
		var fileSaved int
		var fileErr string
		fileTargets := localFileTargets(cfg)
		if cfg.SaveFile && len(fileTargets) > 0 {
			broadcast("sched_phase", map[string]interface{}{"run": runNum, "phase": "file"})
			n, err := saveConfigsToFile(fileTargets, fileMinSpeed(cfg))
			fileSaved = n
			if err != nil {
				fileErr = err.Error()
				fmt.Printf("⚠  [%s] Save-to-file error: %v\n", time.Now().Format("2006-01-02 15:04:05"), err)
			}
			if n > 0 {
				fmt.Printf("✅  [%s] Saved %d configs to %d file(s)\n", time.Now().Format("2006-01-02 15:04:05"), n, len(fileTargets))
			}
		}

		// ── Save the log ────────────────────────────────────────────────
		entry := collectSchedLog(runNum, runStart)
		entry.GithubPublished = ghPublished
		entry.GithubErr = ghErr
		entry.GithubMinSpeed = cfg.MinSpeedMBps
		entry.FileSaved = fileSaved
		entry.FileErr = fileErr

		// Snapshot this run's full results so it can be reviewed later (View on
		// the run card opens it in a new tab). Keeps the last N; session-only.
		entry.SnapshotID = saveSnapshot(fmt.Sprintf("Run #%d · %s", runNum, runStart.Format("15:04:05")))

		app.schedMu.Lock()
		app.schedLogs = append(app.schedLogs, entry)
		app.schedMu.Unlock()
		broadcast("sched_run_done", entry)

		if stopped() {
			if cfg.ParallelTimer {
				<-timerDone
			}
			break
		}

		// ── Pause until the next run ───────────────────────────────────
		if cfg.ParallelTimer {
			// Wait for the background timer to finish (it may already have)
			broadcast("sched_phase", map[string]interface{}{"run": runNum, "phase": "parallel_settling"})
			<-timerDone
			// If the timer already expired — a small stop check, then the next run
			if stopped() {
				break
			}
			// If the timer has not expired yet — <-timerDone already blocked above
			elapsed := time.Since(timerStarted)
			remaining := time.Duration(cfg.IntervalMin)*time.Minute - elapsed
			if remaining > 0 {
				// This case should not happen (timerDone is closed only after a full cycle),
				// but keep an extra guard just in case
				time.Sleep(remaining)
			}
		} else {
			// Sequential mode: the pause starts AFTER the test finishes
			total := cfg.IntervalMin * 60
			for i := 0; i < total; i++ {
				if stopped() {
					broadcast("sched_stopped", nil)
					return
				}
				if i%15 == 0 {
					broadcast("sched_countdown", map[string]interface{}{
						"phase": "wait", "remaining_sec": total - i,
						"interval_min": cfg.IntervalMin, "run": runNum,
					})
				}
				time.Sleep(time.Second)
			}
		}
	}
	broadcast("sched_stopped", nil)
}
