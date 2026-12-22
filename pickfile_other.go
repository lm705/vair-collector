//go:build !windows

package main

import "fmt"

// pickFilesNative is Windows-only (the collector ships for Windows). On other
// platforms the native dialog isn't available.
func pickFilesNative(multi bool, title, filter string) ([]string, error) {
	return nil, fmt.Errorf("native file dialog is only available on Windows")
}
