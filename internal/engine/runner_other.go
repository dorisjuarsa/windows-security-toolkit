//go:build !windows

package engine

import (
	"errors"
	"os/exec"
)

func configureCmdWindow(_ *exec.Cmd) {}

// OpenExeFileDialog is only supported on Windows.
func OpenExeFileDialog() (string, error) {
	return "", errors.New("dialog browse .exe hanya tersedia di Windows")
}

// OpenFolderInExplorer opens folder on non-Windows via xdg-open (best effort).
func OpenFolderInExplorer(dir string) error {
	return exec.Command("xdg-open", dir).Start()
}

// OpenURLInBrowser opens URL on non-Windows via xdg-open (best effort).
func OpenURLInBrowser(rawURL string) error {
	return exec.Command("xdg-open", rawURL).Start()
}
