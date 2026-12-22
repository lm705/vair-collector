package main

import (
	"os"
	"path/filepath"
	"testing"
)

// An engine named without a folder — the way the README starts the collector —
// is started by its full path: found by the name alone, it could not be run.
func TestAnEngineNamedWithoutAFolderGetsItsPath(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	back, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(filepath.Dir(self)); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(back)
	name := filepath.Base(self)
	settingsMu.Lock()
	saved := appSettings
	appSettings.XrayPath = name
	settingsMu.Unlock()
	defer func() {
		settingsMu.Lock()
		appSettings = saved
		settingsMu.Unlock()
	}()
	if got := currentXrayBin(); !filepath.IsAbs(got) || filepath.Base(got) != name {
		t.Errorf("chosen in the settings: %q", got)
	}
	if got := engineFile("no-such-engine"); got != "no-such-engine" {
		t.Errorf("a name to look up on PATH became %q", got)
	}
}
