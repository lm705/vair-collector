//go:build !windows

package main

// installConsoleCtrlHandler is a no-op off Windows (the SIGINT/SIGTERM handler
// in main covers process cleanup there).
func installConsoleCtrlHandler() {}
