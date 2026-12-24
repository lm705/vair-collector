package main

import (
	"os"
	"testing"
)

// TestMain keeps the tests away from the settings of the user's own collector.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "vair-collector-test-")
	if err != nil {
		panic(err)
	}
	os.Setenv("LOCALAPPDATA", dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
