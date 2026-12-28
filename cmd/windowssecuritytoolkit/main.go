package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dorisjuarsa/windows-security-toolkit/internal/config"
	"github.com/dorisjuarsa/windows-security-toolkit/internal/engine"
	"github.com/dorisjuarsa/windows-security-toolkit/internal/httpapi"
	"github.com/dorisjuarsa/windows-security-toolkit/internal/tray"
	"github.com/dorisjuarsa/windows-security-toolkit/internal/updater"
	"github.com/dorisjuarsa/windows-security-toolkit/internal/webui"
)

func main() {
	updater.CleanupOldBinary()

	baseDirFlag := flag.String("dir", "", "Direktori kerja toolkit (lokasi config.json, scripts, logs, backups)")
	portFlag := flag.Int("port", 9292, "Port HTTP lokal (selalu di-bind hanya ke 127.0.0.1)")
	noBrowserFlag := flag.Bool("no-browser", false, "Jangan buka browser otomatis saat start")
	noElevateFlag := flag.Bool("no-elevate", false, "Lewati permintaan UAC otomatis")
	flag.Parse()

	// Auto-elevate UAC on Windows unless explicitly bypassed
	if !*noElevateFlag {
		if elevatedAndExiting := ensureElevatedIfWindows(); elevatedAndExiting {
			return
		}
	}

	baseDir := resolveBaseDir(*baseDirFlag)

	runner, err := engine.NewRunner(baseDir)
	if err != nil {
		showFatalError("Gagal Inisialisasi Engine", fmt.Sprintf("Tidak dapat menyiapkan engine PowerShell di %s:\n%v", baseDir, err))
		return
	}

	cfgMgr, err := config.NewManager(baseDir)
	if err != nil {
		showFatalError("Gagal Membaca Konfigurasi", fmt.Sprintf("Tidak dapat memuat config.json:\n%v", err))
		return
	}

	token, err := generateSessionToken()
	if err != nil {
		showFatalError("Gagal Inisialisasi Keamanan", fmt.Sprintf("Gagal membuat token sesi acak: %v", err))
		return
	}

	// Strictly bind ONLY to 127.0.0.1 (fallback to random loopback port if 9292 is busy)
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *portFlag))
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			showFatalError("Gagal Membuka Port Lokal", fmt.Sprintf("Tidak dapat bind ke 127.0.0.1: %v", err))
			return
		}
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	dashboardURL := fmt.Sprintf("http://127.0.0.1:%d/?token=%s", tcpAddr.Port, token)

	checker := updater.New(updater.CurrentVersion, updater.DefaultManifestURL)
	checker.CheckAsync()

	apiSrv := httpapi.New(cfgMgr, runner, checker, webui.FS(), token)
	srv := &http.Server{
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	var trayCtrl tray.Controller

	apiSrv.SetSelfUpdateHandler(func(newExePath string) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
		_ = updater.LaunchUpdated(newExePath)
		if trayCtrl != nil {
			trayCtrl.Quit()
		}
	})

	apiSrv.SetQuitHandler(func() {
		if trayCtrl != nil {
			trayCtrl.Quit()
		}
	})

	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("HTTP server error: %v", err)
		}
	}()

	runner.RecordLog("OK", fmt.Sprintf("Windows Security Toolkit v%s siap di 127.0.0.1:%d (100%% Lokal + Token Sesi). Engine PS1 tersinkron di %s.", updater.CurrentVersion, tcpAddr.Port, baseDir))

	if !*noBrowserFlag {
		go func() {
			time.Sleep(250 * time.Millisecond)
			_ = engine.OpenURLInBrowser(dashboardURL)
		}()
	}

	trayCtrl = tray.New(tray.Callbacks{
		DashboardURL: dashboardURL,
		OnQuit: func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
		},
	})
	trayCtrl.SetStatus(fmt.Sprintf("Aktif (127.0.0.1:%d)", tcpAddr.Port))

	if err := trayCtrl.Run(); err != nil {
		log.Fatalf("Tray error: %v", err)
	}
}

func generateSessionToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func resolveBaseDir(override string) string {
	if strings.TrimSpace(override) != "" {
		abs, err := filepath.Abs(override)
		if err == nil {
			return abs
		}
		return override
	}
	if exe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		dir := filepath.Dir(exe)
		// If running during development from repo/dist/, use repo/win-client-hardening if present
		if strings.EqualFold(filepath.Base(dir), "dist") {
			cand := filepath.Join(filepath.Dir(dir), "win-client-hardening")
			if st, err := os.Stat(cand); err == nil && st.IsDir() {
				return cand
			}
		}
		return dir
	}
	wd, _ := os.Getwd()
	return wd
}
