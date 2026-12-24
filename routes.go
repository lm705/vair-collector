package main

import "net/http"

// webInterface is the page and its API. What changes something is asked for
// with POST only: a GET is what a link or a picture on somebody's page can send.
func webInterface() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(indexHTML))
	})
	for pattern, h := range map[string]http.HandlerFunc{
		"GET /api/stream":                  handleSSE,
		"POST /api/fetch":                  handleFetch,
		"POST /api/ping/all":               handlePingAll,
		"POST /api/ping/stop":              handleTestStop,
		"POST /api/speed/all":              handleSpeedAll,
		"POST /api/speed/stop":             handleTestStop,
		"GET /api/export/ping":             handleExportPing,
		"GET /api/export/speed":            handleExportSpeed,
		"POST /api/schedule/start":         handleScheduleStart,
		"POST /api/schedule/save":          handleScheduleSave,
		"POST /api/schedule/stop":          handleScheduleStop,
		"GET /api/rename-preview":          handleRenamePreview,
		"GET /api/settings":                handleSettings,
		"POST /api/settings":               handleSettingsSave,
		"POST /api/sources":                handleSources,
		"POST /api/export":                 handleExport,
		"POST /api/import":                 handleImport,
		"POST /api/open-folder":            handleOpenFolder,
		"POST /api/geodb":                  handleGeoDB,
		"POST /api/pick-file":              handlePickFile,
		"POST /api/read-source-file":       handleReadSourceFile,
		"POST /api/engine":                 handleEngine,
		"GET /api/snapshot/data":           handleSnapshotData,
		"GET /api/snapshot/rename-preview": handleSnapshotRenamePreview,
	} {
		mux.HandleFunc(pattern, h)
	}
	return guarded(mux)
}
