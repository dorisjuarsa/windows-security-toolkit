//go:build windows && setupinstaller

package main

import (
	"bytes"
	"compress/gzip"
	"embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/dorisjuarsa/windows-security-toolkit/internal/updater"
)

//go:embed payload/WindowsSecurityToolkit.exe.gz
//go:embed payload/config.json
var payloadFS embed.FS

const (
	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	mbIconError       = 0x00000010
	mbIconQuestion    = 0x00000020
	mbIconInformation = 0x00000040
	mbDefButton1      = 0x00000000
	idYes             = 6

	defaultInstallDir = `C:\WindowsSecurityToolkit`
	exeFileName       = "WindowsSecurityToolkit.exe"
)

var (
	modUser32         = syscall.NewLazyDLL("user32.dll")
	modShell32        = syscall.NewLazyDLL("shell32.dll")
	procMessageBoxW   = modUser32.NewProc("MessageBoxW")
	procIsUserAnAdmin = modShell32.NewProc("IsUserAnAdmin")
	procShellExecuteW = modShell32.NewProc("ShellExecuteW")
)

func messageBox(title, text string, flags uint32) int {
	tPtr, _ := syscall.UTF16PtrFromString(title)
	mPtr, _ := syscall.UTF16PtrFromString(text)
	ret, _, _ := procMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(mPtr)),
		uintptr(unsafe.Pointer(tPtr)),
		uintptr(flags),
	)
	return int(ret)
}

func ensureAdminForSetup() bool {
	r, _, _ := procIsUserAnAdmin.Call()
	if r != 0 {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	dir, _ := syscall.UTF16PtrFromString(filepath.Dir(exe))
	ret, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		0,
		uintptr(unsafe.Pointer(dir)),
		1,
	)
	return ret > 32
}

func main() {
	if ensureAdminForSetup() {
		return
	}

	bundledVer := "v" + updater.CurrentVersion
	targetVer := bundledVer
	var downloadedExe []byte

	// Hybrid Online Check (3s timeout): if GitHub has a newer release, offer direct download + SHA-256 verification
	checker := updater.New(updater.CurrentVersion, updater.DefaultManifestURL)
	st := checker.CheckNow()
	if st.State == "update_available" && st.ExeURL != "" {
		askOnline := fmt.Sprintf(
			"Versi lebih baru (v%s) tersedia di GitHub!\n(Installer offline ini membawa %s.)\n\nIngin mengunduh & memasang versi terbaru v%s langsung secara online?\n\n• Pilih YES untuk unduh & pasang v%s (dengan verifikasi SHA-256)\n• Pilih NO untuk tetap memasang versi offline %s",
			st.LatestVersion,
			bundledVer,
			st.LatestVersion,
			st.LatestVersion,
			bundledVer,
		)
		if messageBox("Update Online Tersedia — v"+st.LatestVersion, askOnline, mbYesNo|mbIconQuestion|mbDefButton1) == idYes {
			raw, err := updater.DownloadAndVerifyExe(st.ExeURL, st.ExeSHA256)
			if err == nil {
				downloadedExe = raw
				targetVer = "v" + st.LatestVersion
			} else {
				fbMsg := fmt.Sprintf(
					"Gagal mengunduh versi online v%s:\n%v\n\nTetap lanjutkan memasang versi offline %s?",
					st.LatestVersion,
					err,
					bundledVer,
				)
				if messageBox("Unduhan Online Gagal", fbMsg, mbYesNo|mbIconError|mbDefButton1) != idYes {
					return
				}
			}
		}
	}

	installDir := defaultInstallDir
	if err := ensureDirWritable(installDir); err != nil {
		messageBox(
			"Hak Akses Administrator Diperlukan",
			fmt.Sprintf("Gagal mengakses folder instalasi %s:\n%v\n\nJalankan WindowsSecurityToolkit-Setup.exe sebagai Administrator (akun Service).", installDir, err),
			mbOK|mbIconError,
		)
		return
	}

	dstExe := filepath.Join(installDir, exeFileName)
	isUpdate := fileExists(dstExe)

	if isUpdate {
		msg := fmt.Sprintf(
			"Windows Security Toolkit sudah terpasang di:\n%s\n\nApakah Anda ingin MENUTUP aplikasi yang sedang berjalan dan MEMPERBARUI ke versi %s?\n\n(File config.local.json, folder logs\\, dan backups\\ Anda tetap 100%% aman dan tidak dihapus.)",
			installDir,
			targetVer,
		)
		if messageBox("Update Windows Security Toolkit "+targetVer, msg, mbYesNo|mbIconQuestion|mbDefButton1) != idYes {
			return
		}
	} else {
		msg := fmt.Sprintf(
			"Pasang Windows Security Toolkit %s ke:\n%s\n\nInstaller akan membuat folder instalasi rapi (tanpa auto-start), shortcut di Desktop & Start Menu, lalu membuka Dashboard Lokal (127.0.0.1).\n\nLanjutkan instalasi?",
			targetVer,
			installDir,
		)
		if messageBox("Install Windows Security Toolkit "+targetVer, msg, mbYesNo|mbIconQuestion|mbDefButton1) != idYes {
			return
		}
	}

	stopRunningProcess()

	for _, sub := range []string{"scripts", "logs", "backups"} {
		if err := os.MkdirAll(filepath.Join(installDir, sub), 0o755); err != nil {
			messageBox("Gagal Instalasi", fmt.Sprintf("Gagal membuat folder %s:\n%v", sub, err), mbOK|mbIconError)
			return
		}
	}

	rawExe := downloadedExe
	if len(rawExe) == 0 {
		var err error
		rawExe, err = readBundledExe()
		if err != nil {
			messageBox("Gagal Instalasi", err.Error(), mbOK|mbIconError)
			return
		}
	}

	if err := writeExeWithRetry(dstExe, rawExe); err != nil {
		messageBox(
			"Gagal Menyalin Aplikasi",
			fmt.Sprintf("Gagal menulis %s:\n%v\n\nPastikan WindowsSecurityToolkit.exe sudah ditutup dari System Tray lalu coba lagi.", dstExe, err),
			mbOK|mbIconError,
		)
		return
	}

	// Write base config.json (NEVER overwrite config.local.json!)
	if cfgBytes, err := payloadFS.ReadFile("payload/config.json"); err == nil {
		_ = os.WriteFile(filepath.Join(installDir, "config.json"), cfgBytes, 0o644)
	}

	// Create Desktop & Start Menu shortcuts (On-Demand tool — intentionally no Startup auto-start)
	_ = createShortcut(filepath.Join(os.Getenv("USERPROFILE"), "Desktop", "Windows Security Toolkit.lnk"), dstExe, installDir)
	_ = createShortcut(filepath.Join(os.Getenv("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", "Windows Security Toolkit.lnk"), dstExe, installDir)

	actionWord := "terpasang"
	if isUpdate {
		actionWord = "diperbarui"
	}
	doneMsg := fmt.Sprintf(
		"Windows Security Toolkit %s berhasil %s di:\n%s\n\nJalankan Windows Security Toolkit & buka Dashboard sekarang?",
		targetVer,
		actionWord,
		installDir,
	)
	if messageBox("Selesai — Windows Security Toolkit "+targetVer, doneMsg, mbYesNo|mbIconInformation|mbDefButton1) == idYes {
		launchCmd := exec.Command(dstExe)
		launchCmd.Dir = installDir
		_ = launchCmd.Start()
	}
}

func readBundledExe() ([]byte, error) {
	gzBytes, err := payloadFS.ReadFile("payload/WindowsSecurityToolkit.exe.gz")
	if err != nil {
		return nil, fmt.Errorf("payload embedded hilang: %w", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		return nil, fmt.Errorf("gagal membaca gzip payload: %w", err)
	}
	rawExe, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil {
		return nil, fmt.Errorf("gagal dekompresi payload: %w", err)
	}
	if len(rawExe) < 1024 || rawExe[0] != 'M' || rawExe[1] != 'Z' {
		return nil, errors.New("payload executable tidak valid")
	}
	return rawExe, nil
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func ensureDirWritable(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	probe := filepath.Join(dir, ".write_test.tmp")
	if err := os.WriteFile(probe, []byte("ok"), 0o644); err != nil {
		return err
	}
	_ = os.Remove(probe)
	return nil
}

func stopRunningProcess() {
	cmd := exec.Command("taskkill", "/IM", exeFileName, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
	time.Sleep(350 * time.Millisecond)
}

func writeExeWithRetry(dstPath string, rawExe []byte) error {
	tmpPath := dstPath + ".new"
	if err := os.WriteFile(tmpPath, rawExe, 0o755); err != nil {
		return err
	}

	var lastErr error
	for attempt := 0; attempt < 12; attempt++ {
		if fileExists(dstPath) {
			if err := os.Remove(dstPath); err != nil {
				lastErr = err
				if attempt == 2 {
					stopRunningProcess()
				}
				time.Sleep(250 * time.Millisecond)
				continue
			}
		}
		if err := os.Rename(tmpPath, dstPath); err != nil {
			lastErr = err
			time.Sleep(250 * time.Millisecond)
			continue
		}
		return nil
	}
	_ = os.Remove(tmpPath)
	return lastErr
}

func createShortcut(lnkPath, targetExe, workDir string) error {
	if err := os.MkdirAll(filepath.Dir(lnkPath), 0o755); err != nil {
		return err
	}
	esc := func(s string) string {
		return strings.ReplaceAll(s, "'", "''")
	}
	psScript := fmt.Sprintf(
		"$ws = New-Object -ComObject WScript.Shell; $sc = $ws.CreateShortcut('%s'); $sc.TargetPath = '%s'; $sc.WorkingDirectory = '%s'; $sc.IconLocation = '%s,0'; $sc.Description = 'Windows Security Toolkit'; $sc.Save()",
		esc(lnkPath),
		esc(targetExe),
		esc(workDir),
		esc(targetExe),
	)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}
