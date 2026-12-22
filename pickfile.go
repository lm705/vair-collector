package main

// pickfile.go — native "Open File" dialog endpoint. The collector runs locally
// on the user's machine, so a real OS file-picker is the natural way to choose
// an engine binary or a local config file by its actual path — no upload, no
// copy. The dialog is shown IN-PROCESS via the Win32 common dialog
// (pickfile_windows.go); no child process is spawned, so nothing can orphan.

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
)

// writeJSON writes v as a JSON response.
func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// handlePickFile opens the native file dialog and returns the chosen path(s) as
// JSON {"paths": [...]}. Query params: multi=1, filter=exe|config, title=...
// pickFilesNative is implemented per-platform (see pickfile_windows.go).
func handlePickFile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	multi := r.URL.Query().Get("multi") == "1"
	filter := r.URL.Query().Get("filter")
	title := r.URL.Query().Get("title")
	paths, err := pickFilesNative(multi, title, filter)
	if err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error(), "paths": []string{}})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "paths": paths})
}

// handleReadSourceFile reads a local text file that lists source URLs (one per
// line; blank lines and #/// comments ignored) and returns the http(s) URLs it
// contains. Used by the Config Sources "Add file(s)" import so a file of
// raw.github source links becomes a set of sources. It also reports whether the
// file instead looks like a list of proxy configs (so the caller can add the
// file itself as a local config source).
func handleReadSourceFile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", 405)
		return
	}
	path := strings.TrimSpace(r.URL.Query().Get("path"))
	if path == "" {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		path = strings.TrimSpace(string(b))
	}
	if path == "" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "empty path", "urls": []string{}})
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error(), "urls": []string{}})
		return
	}
	var urls []string
	hasConfig := false
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			urls = append(urls, line)
		} else if looksLikeNodeURL(line) {
			hasConfig = true
		}
	}
	writeJSON(w, map[string]interface{}{"ok": true, "urls": urls, "has_config": hasConfig})
}
