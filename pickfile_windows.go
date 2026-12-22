//go:build windows

package main

// pickfile_windows.go — native Win32 "Open File" dialog via comdlg32's
// GetOpenFileNameW, called directly from the collector process. Running the
// dialog in-process (instead of shelling out to PowerShell) means it always
// appears on the user's desktop, on top of the active window, and CANNOT leave
// an orphaned child process behind.

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	modComdlg32          = syscall.NewLazyDLL("comdlg32.dll")
	procGetOpenFileNameW = modComdlg32.NewProc("GetOpenFileNameW")
	procCommDlgError     = modComdlg32.NewProc("CommDlgExtendedError")
	modUser32            = syscall.NewLazyDLL("user32.dll")
	procGetForegroundWin = modUser32.NewProc("GetForegroundWindow")
)

// openFileNameW mirrors the Win32 OPENFILENAMEW struct. Field order and types
// match the C layout so Go's natural struct alignment produces the same memory
// layout on 386/amd64/arm64 Windows.
type openFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

const (
	ofnNoChangeDir      = 0x00000008
	ofnPathMustExist    = 0x00000800
	ofnFileMustExist    = 0x00001000
	ofnAllowMultiselect = 0x00000200
	ofnExplorer         = 0x00080000
)

// pickFilesNative shows the Win32 open-file dialog and returns the selected
// absolute path(s). It returns (nil, nil) when the user cancels.
func pickFilesNative(multi bool, title, filter string) ([]string, error) {
	// The common dialog needs an STA thread; lock this goroutine to its OS
	// thread for the duration of the call.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	filterUTF16, err := buildFilter(filter)
	if err != nil {
		return nil, err
	}

	// Buffer for the returned path(s). Multi-select packs them as
	// "dir\0name1\0name2\0\0", so make it generous.
	buf := make([]uint16, 1<<16)

	var titlePtr *uint16
	if title != "" {
		if t, err := syscall.UTF16PtrFromString(title); err == nil {
			titlePtr = t
		}
	}

	// Owner = the current foreground window (the browser), so the dialog appears
	// on top of it and is modal to it.
	owner, _, _ := procGetForegroundWin.Call()

	ofn := openFileNameW{
		hwndOwner:    owner,
		lpstrFilter:  &filterUTF16[0],
		nFilterIndex: 1,
		lpstrFile:    &buf[0],
		nMaxFile:     uint32(len(buf)),
		lpstrTitle:   titlePtr,
		flags:        ofnExplorer | ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir,
	}
	if multi {
		ofn.flags |= ofnAllowMultiselect
	}
	ofn.lStructSize = uint32(unsafe.Sizeof(ofn))

	ret, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if ret == 0 {
		// 0 = cancelled OR an error. CommDlgExtendedError distinguishes them; a
		// non-zero code is a real error, 0 means the user simply cancelled.
		if code, _, _ := procCommDlgError.Call(); code != 0 {
			return nil, fmt.Errorf("open dialog error 0x%X", code)
		}
		return nil, nil
	}
	return parseOFNResult(buf), nil
}

// buildFilter builds the "Label\0pattern\0Label\0pattern\0\0" filter block for
// the given kind ("exe", "config" or "" = any).
func buildFilter(kind string) ([]uint16, error) {
	var pairs [][2]string
	switch kind {
	case "exe":
		pairs = [][2]string{{"Executable (*.exe)", "*.exe"}, {"All files (*.*)", "*.*"}}
	case "config":
		pairs = [][2]string{{"Config lists (*.txt;*.dat;*.conf)", "*.txt;*.dat;*.conf"}, {"All files (*.*)", "*.*"}}
	default:
		pairs = [][2]string{{"All files (*.*)", "*.*"}}
	}
	var out []uint16
	for _, p := range pairs {
		for _, s := range p {
			u, err := syscall.UTF16FromString(s) // includes trailing NUL
			if err != nil {
				return nil, err
			}
			out = append(out, u...)
		}
	}
	out = append(out, 0) // final double-NUL terminator
	return out, nil
}

// parseOFNResult splits the OPENFILENAME result buffer into absolute paths.
// Single selection: one full path. Multi selection: "dir\0name1\0name2\0\0".
func parseOFNResult(buf []uint16) []string {
	var parts []string
	start := 0
	for i := 0; i < len(buf); i++ {
		if buf[i] != 0 {
			continue
		}
		if i == start { // empty segment == double-NUL == end of list
			break
		}
		parts = append(parts, syscall.UTF16ToString(buf[start:i]))
		start = i + 1
	}
	switch {
	case len(parts) == 0:
		return nil
	case len(parts) == 1:
		return parts // a single full path
	default:
		dir := parts[0]
		out := make([]string, 0, len(parts)-1)
		for _, name := range parts[1:] {
			out = append(out, dir+`\`+name)
		}
		return out
	}
}
