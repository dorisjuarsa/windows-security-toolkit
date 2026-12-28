//go:build windows

package engine

import (
	"os/exec"
	"syscall"
	"unsafe"
)

func configureCmdWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow: true,
	}
}

// OpenExeFileDialog shows a native Win32 Open File Dialog filtered for .exe files.
// Returns selected path or empty string if cancelled.
func OpenExeFileDialog() (string, error) {
	comdlg32 := syscall.NewLazyDLL("comdlg32.dll")
	procGetOpenFileNameW := comdlg32.NewProc("GetOpenFileNameW")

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
		pvReserved        unsafe.Pointer
		dwReserved        uint32
		flagsEx           uint32
	}

	const (
		ofnFileMustExist = 0x00001000
		ofnPathMustExist = 0x00000800
		ofnNoChangeDir   = 0x00000008
	)

	// Double-NUL terminated filter string
	filterStr := "Aplikasi Executable (*.exe)\x00*.exe\x00Semua File (*.*)\x00*.*\x00\x00"
	filterUTF16 := utf16WithNuls(filterStr)
	titlePtr, _ := syscall.UTF16PtrFromString("Pilih File Aplikasi (.exe) untuk Whitelist")
	initDirPtr, _ := syscall.UTF16PtrFromString(`C:\Program Files`)
	buf := make([]uint16, 4096)

	ofn := openFileNameW{
		lStructSize:     uint32(unsafe.Sizeof(openFileNameW{})),
		lpstrFilter:     &filterUTF16[0],
		nFilterIndex:    1,
		lpstrFile:       &buf[0],
		nMaxFile:        uint32(len(buf)),
		lpstrInitialDir: initDirPtr,
		lpstrTitle:      titlePtr,
		flags:           ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir,
	}

	ret, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if ret == 0 {
		return "", nil
	}
	return syscall.UTF16ToString(buf), nil
}

func utf16WithNuls(s string) []uint16 {
	runes := []rune(s)
	out := make([]uint16, 0, len(runes)+1)
	for _, r := range runes {
		out = append(out, uint16(r))
	}
	return out
}

// OpenFolderInExplorer opens a local directory in Windows Explorer.
func OpenFolderInExplorer(dir string) error {
	cmd := exec.Command("explorer.exe", dir)
	return cmd.Start()
}

// OpenURLInBrowser launches the default Windows browser to the given URL.
func OpenURLInBrowser(rawURL string) error {
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL)
	return cmd.Start()
}
