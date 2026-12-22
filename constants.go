package main

import (
	"time"
)

// ─────────────────────────────────────────────────────────────────────────────
// Constants and defaults (timings/timeouts synchronized with Vair).
// Values marked as default* can be overridden via vair-collector-settings.json
// and the UI (see settings.go).
// ─────────────────────────────────────────────────────────────────────────────

const (
	// Ping — defaults as in Vair.
	pingTestURLDefault = "https://www.gstatic.com/generate_204"
	pingRounds         = 3
	startupTimeout     = 4 * time.Second
	dialTimeout        = 5 * time.Second
	xrayStartupTimeout = 8 * time.Second

	// Speed — defaults as in Vair (a 50 MB source fills the measurement window;
	// we actually read only until the speedDuration deadline).
	speedTestURLDefault     = "https://speed.cloudflare.com/__down?bytes=50000000"
	speedUserAgent          = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
	speedFallbackDefaultURL = "http://cachefly.cachefly.net/100mb.test"

	fetchConcurrency = 15
	webPort          = 8080 // default web UI port; --port or the start-up question (port.go) override it

	// Configurable defaults (overridable in settings.json), values as in Vair.
	defaultPingTimeoutMs    = 1500
	defaultWarmupTimeoutMs  = 4000
	defaultSpeedDurationSec = 4
	defaultPingConcurrency  = 10
	defaultSpeedConcurrency = 5

	// Allowed ranges (clamps) — as in Vair.
	minPingTimeoutMs    = 200
	maxPingTimeoutMs    = 10000
	minWarmupTimeoutMs  = 200
	maxWarmupTimeoutMs  = 20000
	minSpeedDurationSec = 1
	maxSpeedDurationSec = 60
	maxPingConcurrency  = 200
	maxSpeedConcurrency = 100
)
