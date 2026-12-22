//go:build windows

package main

import (
	"os"
	"syscall"
	"unsafe"
)

// ── Kill-on-close Job Object ────────────────────────────────────────────────
// Belt-and-suspenders for process cleanup: the console handler below kills the
// tracked engines on a graceful close, but a crash or a Task-Manager "End task"
// would skip it. Assigning the collector to a Job Object with KILL_ON_JOB_CLOSE
// makes Windows terminate every child (xray / sing-box) in the job the instant
// the collector dies for ANY reason — so nothing can be orphaned.

type jobBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobIoCounters struct {
	ReadOperationCount, WriteOperationCount, OtherOperationCount uint64
	ReadTransferCount, WriteTransferCount, OtherTransferCount    uint64
}

type jobExtendedLimitInformation struct {
	BasicLimitInformation jobBasicLimitInformation
	IoInfo                jobIoCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x2000
)

// setupKillOnCloseJob puts the current process (and thus its future children)
// into a job that terminates all members when the job handle is released — i.e.
// when the collector process exits, however it exits. The handle is deliberately
// leaked so the job lives for the whole process lifetime. Best-effort: any
// failure (e.g. already inside a restrictive job) is ignored.
func setupKillOnCloseJob() {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	createJob := kernel32.NewProc("CreateJobObjectW")
	setInfo := kernel32.NewProc("SetInformationJobObject")
	assign := kernel32.NewProc("AssignProcessToJobObject")
	getCurProc := kernel32.NewProc("GetCurrentProcess")

	hJob, _, _ := createJob.Call(0, 0)
	if hJob == 0 {
		return
	}
	var info jobExtendedLimitInformation
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	if r, _, _ := setInfo.Call(hJob, jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info)); r == 0 {
		return
	}
	cur, _, _ := getCurProc.Call()
	assign.Call(hJob, cur) //nolint:errcheck — best effort
}

// installConsoleCtrlHandler registers a Windows console control handler so that
// closing the console window (the ✕), a logoff/shutdown, or Ctrl+C / Ctrl+Break
// terminates the collector AND its tracked engine processes. Without it, closing
// the window can leave the HTTP server and xray/sing-box children running in the
// background. Our handler is called before Go's default one; returning TRUE
// means "handled", so we get to clean up and exit on our own terms.
func installConsoleCtrlHandler() {
	// Guarantee children die with us even on a crash / forced kill.
	setupKillOnCloseJob()

	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	setConsoleCtrlHandler := kernel32.NewProc("SetConsoleCtrlHandler")
	handler := syscall.NewCallback(func(ctrlType uint32) uintptr {
		// CTRL_C_EVENT=0, CTRL_BREAK_EVENT=1, CTRL_CLOSE_EVENT=2,
		// CTRL_LOGOFF_EVENT=5, CTRL_SHUTDOWN_EVENT=6 — all mean "we're going away".
		killAllTrackedProcs()
		os.Exit(0)
		return 1 // TRUE = handled
	})
	setConsoleCtrlHandler.Call(handler, 1) // add = TRUE
}
