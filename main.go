// vair-collector — collects and tests proxy configs (VLESS, VMess, Trojan,
// Shadowsocks, Hysteria2, TUIC).
// Sources: GitHub repositories / URLs / local files (configured in the UI).
// Stage 1: real-delay ping through xray-core or sing-box (engine.go picks).
// Stage 2: re-ping + speed measurement through the same engine.
// Web UI: http://localhost:8080 — the port is asked at start-up in a console,
// or given with --port (port.go).
//
// Run:
//
//	go run . xray.exe
//	go run . xray.exe sing-box.exe --port 8090
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func main() {
	// Positional args: xray.exe [sing-box.exe], in any order with --port N.
	var positionals []string
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			positionals = append(positionals, a)
			continue
		}
		if a == "--port" || a == "-port" {
			i++ // its value
			continue
		}
		if !strings.HasPrefix(a, "--port=") && !strings.HasPrefix(a, "-port=") {
			fmt.Fprintf(os.Stderr, "⚠  unknown option %s (ignored) — the only option is --port N\n", a)
			// Old docs advertised --concurrency N / --speed-concurrency N: their
			// number is not an engine path.
			if !strings.Contains(a, "=") && i+1 < len(args) {
				if _, err := strconv.Atoi(args[i+1]); err == nil {
					i++
				}
			}
		}
	}

	xrayBin := ""
	if len(positionals) > 0 {
		xrayBin = engineFile(positionals[0])
	} else {
		// No argument (e.g. a bare double-click): auto-detect xray.exe next to the
		// executable / in the working directory / on PATH — mirrors sing-box.
		xrayBin = detectXray()
	}
	if xrayBin == "" {
		xrayBin = "xray"
	}
	if _, err := exec.LookPath(xrayBin); err != nil {
		if _, err2 := os.Stat(xrayBin); err2 != nil {
			// Not fatal any more: the location can be set in the UI (Auto Run →
			// Engines). Testing simply fails with a clear message until it's set.
			fmt.Fprintf(os.Stderr,
				"⚠  xray not found: %q — set its location in Auto Run → Engines\n"+
					"    Download: https://github.com/XTLS/Xray-core/releases\n", xrayBin)
		}
	}
	app.xrayBin = xrayBin

	// Optional sing-box (2nd positional, or auto-detected next to the exe / in
	// PATH) — enables the QUIC-family protocols Hysteria2 / TUIC and plugin-SS.
	singboxBin := ""
	if len(positionals) > 1 {
		singboxBin = engineFile(positionals[1])
		if _, err := exec.LookPath(singboxBin); err != nil {
			if _, err2 := os.Stat(singboxBin); err2 != nil {
				fmt.Fprintf(os.Stderr, "⚠  sing-box not found: %q — Hysteria2 / TUIC disabled\n", singboxBin)
				singboxBin = ""
			}
		}
	} else {
		singboxBin = detectSingbox()
	}
	app.singboxBin = singboxBin

	loadSettings() // sources + timings from vair-collector-settings.json (or defaults)

	// The web UI's port: --port, or asked in the console (port.go). The listener
	// is opened here so the port can't be taken before the server starts.
	listener, port, err := openWebListener(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "✖ ", err)
		os.Exit(2)
	}

	// Closing the console window (✕), logoff/shutdown, or Ctrl+C must terminate
	// the collector and its engine children — otherwise they linger in the
	// background. Windows delivers those via a console control handler; other
	// platforms via SIGINT/SIGTERM below.
	installConsoleCtrlHandler()

	// On SIGINT/SIGTERM, kill all registered engine processes
	// so no zombies are left in Task Manager
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		fmt.Println("\n⏹  Shutting down — killing all engine processes...")
		killAllTrackedProcs()
		os.Exit(0)
	}()

	// The engines' versions: the probe configs are written for the current
	// generation (xray 26.12+, sing-box 1.14+), and an older engine refuses or
	// misreads parts of them — say so up front rather than in every failed row.
	withVersion := func(kind, bin string) string {
		v := engineVersion(kind, bin)
		if v == "" {
			return bin
		}
		line := bin + "  (v" + v + ")"
		if note := engineVersionNote(kind, v); note != "" {
			line += "\n                       ⚠  " + note
		}
		return line
	}
	singboxLine := "sing-box:          (not set — Hysteria2 / TUIC and the configs xray refuses are disabled)"
	if singboxBin != "" {
		singboxLine = "sing-box:          " + withVersion(engineSingbox, singboxBin)
	}
	fmt.Printf("✅  Vair Collector → http://localhost:%d\n"+
		"    xray:              %s\n"+
		"    %s\n"+
		"    sources:           %d\n"+
		"    ping concurrency:  %d\n"+
		"    speed concurrency: %d\n\n",
		port, withVersion(engineXray, xrayBin), singboxLine, len(getSources()), currentPingConcurrency(), currentSpeedConcurrency())

	initGeo()

	if job, release, busy := running.take(context.Background(), "the fetch"); busy == "" {
		go func() {
			defer release()
			fetchAll(job)
		}()
	}

	if err := listener.Serve(webInterface()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// detectEngine looks for an engine binary in PATH, then next to the executable
// and in the working directory. Returns "" when none is found.
func detectEngine(names ...string) string {
	if p, err := exec.LookPath(names[0]); err == nil {
		return p
	}
	dirs := []string{"."}
	if exe, err := os.Executable(); err == nil {
		dirs = append([]string{filepath.Dir(exe)}, dirs...)
	}
	for _, d := range dirs {
		for _, name := range names {
			p := filepath.Join(d, name)
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	return ""
}

// detectXray finds an xray binary (xray.exe next to the exe / in CWD / on PATH).
func detectXray() string { return detectEngine("xray", "xray.exe") }

// detectSingbox finds a sing-box binary. Returns "" when none is found
// (Hysteria2 / TUIC stay disabled until the user provides one).
func detectSingbox() string { return detectEngine("sing-box", "sing-box.exe") }
