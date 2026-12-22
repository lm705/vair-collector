package main

// SourceDef is a configuration source (a raw text / subscription URL) plus an
// optional group label.
type SourceDef struct {
	URL   string `json:"url"`
	Group string `json:"group"`
	// Disabled excludes the source from fetching/testing — as if the line were
	// commented out. The source stays in the list (and the settings file).
	Disabled bool `json:"disabled,omitempty"`
	// File is the local source-list file this source was imported from (its
	// absolute path), or "" when added manually. Sources imported from the same
	// file are grouped in the UI and can be re-read together.
	File string `json:"file,omitempty"`
}

// sourceDefs is the built-in default source list. It is intentionally empty:
// the active list lives in vair-collector-settings.json and is managed from the
// UI (Auto Run -> Config Sources), so the published code ships without any
// preconfigured sources.
var sourceDefs = []SourceDef{}
