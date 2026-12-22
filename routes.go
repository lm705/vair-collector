package main

import "net/http"

// registerRoutes wires all HTTP endpoints onto http.DefaultServeMux.
func registerRoutes() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(indexHTML))
	})
	http.HandleFunc("/api/stream", handleSSE)
	http.HandleFunc("/api/fetch", handleFetch)
	http.HandleFunc("/api/ping/all", handlePingAll)
	http.HandleFunc("/api/ping/stop", handlePingStop)
	http.HandleFunc("/api/speed/all", handleSpeedAll)
	http.HandleFunc("/api/speed/stop", handleSpeedStop)
	http.HandleFunc("/api/export/ping", handleExportPing)
	http.HandleFunc("/api/export/speed", handleExportSpeed)
	http.HandleFunc("/api/schedule/start", handleScheduleStart)
	http.HandleFunc("/api/schedule/save", handleScheduleSave)
	http.HandleFunc("/api/schedule/stop", handleScheduleStop)
	http.HandleFunc("/api/schedule/logs", handleScheduleLogs)
	http.HandleFunc("/api/schedule/status", handleScheduleStatus)
	http.HandleFunc("/api/rename-preview", handleRenamePreview)
	http.HandleFunc("/api/settings", handleSettings)
	http.HandleFunc("/api/sources", handleSources)
	http.HandleFunc("/api/export", handleExport)
	http.HandleFunc("/api/import", handleImport)
	http.HandleFunc("/api/open-folder", handleOpenFolder)
	http.HandleFunc("/api/geodb", handleGeoDB)
	http.HandleFunc("/api/pick-file", handlePickFile)
	http.HandleFunc("/api/read-source-file", handleReadSourceFile)
	http.HandleFunc("/api/engine", handleEngine)
	http.HandleFunc("/api/snapshot/data", handleSnapshotData)
	http.HandleFunc("/api/snapshot/rename-preview", handleSnapshotRenamePreview)
}
