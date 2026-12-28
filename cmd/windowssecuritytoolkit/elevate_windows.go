//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	elevShell32          = syscall.NewLazyDLL("shell32.dll")
	elevUser32           = syscall.NewLazyDLL("user32.dll")
	procIsUserAnAdmin    = elevShell32.NewProc("IsUserAnAdmin")
	procShellExecuteW    = elevShell32.NewProc("ShellExecuteW")
	procElevMessageBoxW  = elevUser32.NewProc("MessageBoxW")
)

const (
	swShowNormal  = 1
	mbOKIconError = 0x00000010
)

func isRunningAsAdmin() bool {
	ret, _, _ := procIsUserAnAdmin.Call()
	return ret != 0
}

// ensureElevatedIfWindows triggers a native Windows UAC prompt ("runas") when not running as Administrator.
// Returns true if an elevated child was launched (so the current non-admin instance should exit).
func ensureElevatedIfWindows() bool {
	if isRunningAsAdmin() {
		return false
	}

	exe, err := os.Executable()
	if err != nil {
		return false
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	dir, _ := syscall.UTF16PtrFromString(filepath.Dir(exe))

	args := make([]string, 0, len(os.Args))
	for _, a := range os.Args[1:] {
		if strings.ContainsAny(a, " \t\"") {
			args = append(args, `"`+strings.ReplaceAll(a, `"`, `\"`)+`"`)
		} else {
			args = append(args, a)
		}
	}
	params, _ := syscall.UTF16PtrFromString(strings.Join(args, " "))

	ret, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		uintptr(unsafe.Pointer(params)),
		uintptr(unsafe.Pointer(dir)),
		uintptr(swShowNormal),
	)
	// ShellExecuteW returns > 32 on success
	return ret > 32
}

func showFatalError(title, msg string) {
	tPtr, _ := syscall.UTF16PtrFromString(title)
	mPtr, _ := syscall.UTF16PtrFromString(msg)
	procElevMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(mPtr)),
		uintptr(unsafe.Pointer(tPtr)),
		uintptr(mbOKIconError),
	)
}
