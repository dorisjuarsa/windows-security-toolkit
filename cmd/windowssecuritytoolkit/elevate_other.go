//go:build !windows

package main

import "log"

func ensureElevatedIfWindows() bool {
	return false
}

func showFatalError(title, msg string) {
	log.Fatalf("%s: %s", title, msg)
}
