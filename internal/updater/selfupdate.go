package updater

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

// CleanupOldBinary removes leftover *.exe.old from a previous atomic self-update.
func CleanupOldBinary() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	oldPath := exe + ".old"
	for i := 0; i < 3; i++ {
		if err := os.Remove(oldPath); err == nil || os.IsNotExist(err) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// ApplySelfUpdate downloads the new verified WindowsSecurityToolkit.exe and atomically
// swaps it in place using Windows' safe rename-running-exe mechanism (.exe -> .exe.old).
func ApplySelfUpdate(exeURL, expectedSHA256 string) (string, error) {
	if runtime.GOOS != "windows" {
		return "", errors.New("self-update 1-klik hanya tersedia pada Windows")
	}

	rawExe, err := DownloadAndVerifyExe(exeURL, expectedSHA256)
	if err != nil {
		return "", err
	}

	curExe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("gagal mendeteksi lokasi executable saat ini: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(curExe); err == nil {
		curExe = resolved
	}

	newPath := curExe + ".new"
	oldPath := curExe + ".old"

	if err := os.WriteFile(newPath, rawExe, 0o755); err != nil {
		return "", fmt.Errorf("gagal menulis binary sementara (%s): %w", newPath, err)
	}

	_ = os.Remove(oldPath)

	if err := os.Rename(curExe, oldPath); err != nil {
		_ = os.Remove(newPath)
		return "", fmt.Errorf("gagal memindahkan binary lama: %w", err)
	}

	if err := os.Rename(newPath, curExe); err != nil {
		// Rollback rename if swapping fails
		_ = os.Rename(oldPath, curExe)
		_ = os.Remove(newPath)
		return "", fmt.Errorf("gagal memasang binary baru: %w", err)
	}

	return curExe, nil
}

// LaunchUpdated starts the newly swapped executable cleanly in the same working directory.
func LaunchUpdated(exePath string) error {
	cmd := exec.Command(exePath)
	cmd.Dir = filepath.Dir(exePath)
	return cmd.Start()
}
