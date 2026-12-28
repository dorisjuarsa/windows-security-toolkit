package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/dorisjuarsa/windows-security-toolkit/internal/config"
	"github.com/dorisjuarsa/windows-security-toolkit/internal/engine"
	"github.com/dorisjuarsa/windows-security-toolkit/internal/updater"
)

const sessionCookieName = "wch_session"

// Server exposes the strictly loopback-only, token-authenticated Web Dashboard & REST API.
type Server struct {
	cfgMgr        *config.Manager
	runner        *engine.Runner
	checker       *updater.Checker
	staticFS      fs.FS
	token         string
	onSelfUpdate  func(newExePath string)
	onQuit        func()
}

// New creates a new local HTTP API server.
func New(cfgMgr *config.Manager, runner *engine.Runner, checker *updater.Checker, staticFS fs.FS, token string) *Server {
	return &Server{
		cfgMgr:   cfgMgr,
		runner:   runner,
		checker:  checker,
		staticFS: staticFS,
		token:    token,
	}
}

// SetSelfUpdateHandler registers the callback invoked after a verified 1-click self-update swap.
func (s *Server) SetSelfUpdateHandler(fn func(newExePath string)) {
	s.onSelfUpdate = fn
}

// SetQuitHandler registers the callback invoked when the user clicks Keluar in the Dashboard.
func (s *Server) SetQuitHandler(fn func()) {
	s.onQuit = fn
}

// Handler returns the secured root http.Handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Static UI (index.html + style.css + app.js) guarded by loopback + token cookie
	fileServer := http.FileServer(http.FS(s.staticFS))
	mux.HandleFunc("/", s.handleRoot(fileServer))

	// Read / Config endpoints
	mux.HandleFunc("/api/bootstrap", s.authAPI(s.handleBootstrap))
	mux.HandleFunc("/api/live-state", s.authAPI(s.handleLiveState))
	mux.HandleFunc("/api/utility-state", s.authAPI(s.handleUtilityState))
	mux.HandleFunc("/api/config", s.authAPI(s.handleGetConfig))
	mux.HandleFunc("/api/config/local", s.authAPI(s.handleSaveLocalConfig))
	mux.HandleFunc("/api/config/reload", s.authAPI(s.handleReloadConfig))

	// Hardening & Module Apply endpoints
	mux.HandleFunc("/api/apply/hardening", s.authAPI(s.handleApplyHardening))
	mux.HandleFunc("/api/apply/usb", s.authAPI(s.handleApplyUsb))
	mux.HandleFunc("/api/apply/chrome", s.authAPI(s.handleApplyChrome))
	mux.HandleFunc("/api/apply/chrome/reset", s.authAPI(s.handleResetChrome))
	mux.HandleFunc("/api/apply/net", s.authAPI(s.handleApplyNet))
	mux.HandleFunc("/api/apply/ssh/disable", s.authAPI(s.handleDisableSsh))
	mux.HandleFunc("/api/apply/whitelist", s.authAPI(s.handleApplyWhitelist))
	mux.HandleFunc("/api/apply/utility", s.authAPI(s.handleApplyUtility))

	// User Management endpoints
	mux.HandleFunc("/api/users/create", s.authAPI(s.handleCreateUser))
	mux.HandleFunc("/api/users/rename", s.authAPI(s.handleRenameUser))
	mux.HandleFunc("/api/users/role", s.authAPI(s.handleChangeUserRole))
	mux.HandleFunc("/api/users/password", s.authAPI(s.handleResetUserPassword))
	mux.HandleFunc("/api/users/toggle", s.authAPI(s.handleToggleUser))
	mux.HandleFunc("/api/users/delete", s.authAPI(s.handleDeleteUser))

	// Snapshot & Rollback endpoints
	mux.HandleFunc("/api/snapshots/create", s.authAPI(s.handleCreateSnapshot))
	mux.HandleFunc("/api/snapshots/restore", s.authAPI(s.handleRestoreSnapshot))
	mux.HandleFunc("/api/rollback/factory", s.authAPI(s.handleFactoryRollback))

	// Logs, Native Dialogs, Folders, Version & App Control
	mux.HandleFunc("/api/logs/stream", s.authAPI(s.handleLogsStream))
	mux.HandleFunc("/api/logs/clear", s.authAPI(s.handleLogsClear))
	mux.HandleFunc("/api/dialog/browse-exe", s.authAPI(s.handleBrowseExe))
	mux.HandleFunc("/api/open-folder", s.authAPI(s.handleOpenFolder))
	mux.HandleFunc("/api/version", s.authAPI(s.handleVersionStatus))
	mux.HandleFunc("/api/version/check", s.authAPI(s.handleVersionCheck))
	mux.HandleFunc("/api/version/apply", s.authAPI(s.handleVersionApply))
	mux.HandleFunc("/api/app/quit", s.authAPI(s.handleQuit))

	return s.securityHeaders(mux)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackRequest(r) {
			http.Error(w, "403 Forbidden: Dashboard hanya dapat diakses dari localhost (127.0.0.1).", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func isLoopbackRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

func (s *Server) validToken(candidate string) bool {
	if s.token == "" || candidate == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(s.token)) == 1
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if c, err := r.Cookie(sessionCookieName); err == nil && s.validToken(c.Value) {
		return true
	}
	if s.validToken(r.Header.Get("X-WCH-Token")) {
		return true
	}
	if s.validToken(r.URL.Query().Get("token")) {
		return true
	}
	return false
}

func (s *Server) handleRoot(fileServer http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Initial browser launch carries ?token=... -> exchange for HttpOnly SameSite=Strict cookie & redirect clean
		if qTok := r.URL.Query().Get("token"); qTok != "" {
			if !s.validToken(qTok) {
				http.Error(w, "403 Forbidden: Token sesi tidak valid.", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     sessionCookieName,
				Value:    s.token,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}

		if !s.isAuthenticated(r) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<!doctype html><html lang="id"><head><meta charset="utf-8"><title>Akses Ditolak</title></head><body style="font-family:Segoe UI,sans-serif;padding:40px;background:#0f172a;color:#e2e8f0;"><h2>Akses Ditolak (403)</h2><p>Sesi tidak terautentikasi. Buka Dashboard melalui ikon System Tray <strong>WindowsSecurityToolkit.exe</strong>.</p></body></html>`))
			return
		}

		w.Header().Set("Cache-Control", "no-store")
		fileServer.ServeHTTP(w, r)
	}
}

func (s *Server) authAPI(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeJSONError(w, http.StatusForbidden, "Sesi tidak valid. Buka ulang Dashboard dari WindowsSecurityToolkit.exe.")
			return
		}
		// Reject cross-origin state-changing requests
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := r.Header.Get("Origin"); origin != "" {
				if !strings.HasPrefix(origin, "http://127.0.0.1:") && !strings.HasPrefix(origin, "http://localhost:") {
					writeJSONError(w, http.StatusForbidden, "Cross-origin request ditolak.")
					return
				}
			}
		}
		fn(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": msg,
	})
}

func decodeBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4*1024*1024))
	return dec.Decode(dst)
}

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	busy, label := s.runner.BusyState()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"version":          updater.CurrentVersion,
		"base_dir":         s.cfgMgr.BaseDir(),
		"has_local_config": s.cfgMgr.HasLocalOverride(),
		"config":           s.cfgMgr.Get(),
		"version_status":   s.checker.Status(),
		"busy":             busy,
		"busy_label":       label,
		"logs":             s.runner.LogHistory(),
	})
}

func (s *Server) handleLiveState(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	raw, err := s.runner.GetLiveState(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(`{"ok":true,"data":`))
	_, _ = w.Write(raw)
	_, _ = w.Write([]byte(`}`))
}

func (s *Server) handleUtilityState(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	raw, err := s.runner.GetUtilityState(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(`{"ok":true,"data":`))
	_, _ = w.Write(raw)
	_, _ = w.Write([]byte(`}`))
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"has_local_config": s.cfgMgr.HasLocalOverride(),
		"config":           s.cfgMgr.Get(),
	})
}

func (s *Server) handleSaveLocalConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var partial map[string]any
	if err := decodeBody(r, &partial); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Format JSON tidak valid: "+err.Error())
		return
	}
	if err := s.cfgMgr.SaveLocalOverride(partial); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.runner.RecordLog("OK", "Konfigurasi lokal disimpan ke "+s.cfgMgr.LocalPath())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"local_path":       s.cfgMgr.LocalPath(),
		"has_local_config": s.cfgMgr.HasLocalOverride(),
		"config":           s.cfgMgr.Get(),
	})
}

func (s *Server) handleReloadConfig(w http.ResponseWriter, r *http.Request) {
	if err := s.cfgMgr.Reload(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"has_local_config": s.cfgMgr.HasLocalOverride(),
		"config":           s.cfgMgr.Get(),
	})
}

func (s *Server) handleApplyHardening(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		engine.ApplyHardeningRequest
		LocalOverride map[string]any `json:"local_override"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Payload tidak valid: "+err.Error())
		return
	}
	if len(body.LocalOverride) > 0 && !body.DryRun {
		if err := s.cfgMgr.SaveLocalOverride(body.LocalOverride); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "Gagal menyimpan override lokal sebelum Apply: "+err.Error())
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := s.runner.ApplyHardening(ctx, body.ApplyHardeningRequest); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Hardening utama selesai dijalankan!"})
}

func (s *Server) handleApplyUsb(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		Mode     string `json:"mode"`
		BlockMtp bool   `json:"block_mtp"`
		DryRun   bool   `json:"dry_run"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Payload tidak valid: "+err.Error())
		return
	}
	if !body.DryRun {
		_ = s.cfgMgr.SaveLocalOverride(map[string]any{
			"usb_storage": map[string]any{
				"mode":                 body.Mode,
				"block_wpd_mobile_mtp": body.BlockMtp,
			},
		})
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if err := s.runner.ApplyUsb(ctx, body.Mode, body.BlockMtp, body.DryRun); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Kebijakan USB berhasil diterapkan!"})
}

func (s *Server) handleApplyChrome(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		UrlAllowlist       []string `json:"url_allowlist"`
		ExtensionAllowlist []string `json:"extension_allowlist"`
		ListApplyMode      string   `json:"list_apply_mode"`
		DryRun             bool     `json:"dry_run"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Payload tidak valid: "+err.Error())
		return
	}
	if !body.DryRun {
		if err := s.cfgMgr.SaveLocalOverride(map[string]any{
			"chrome_policy": map[string]any{
				"mode":                    "whitelist_only",
				"apply_to_operators_only": true,
				"url_allowlist":           body.UrlAllowlist,
				"extension_allowlist":     body.ExtensionAllowlist,
			},
		}); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if err := s.runner.ApplyChrome(ctx, body.ListApplyMode, body.DryRun); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Kebijakan Chrome & Edge (Khusus Role Operator) berhasil diterapkan!"})
}

func (s *Server) handleResetChrome(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		DryRun bool `json:"dry_run"`
	}
	_ = decodeBody(r, &body)

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if err := s.runner.ResetChrome(ctx, body.DryRun); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Seluruh kebijakan Chrome & Edge berhasil dihapus!"})
}

func (s *Server) handleApplyNet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		CustomRules []any          `json:"custom_rules"`
		OpenSsh     map[string]any `json:"openssh_server"`
		DryRun      bool           `json:"dry_run"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Payload tidak valid: "+err.Error())
		return
	}
	partial := map[string]any{}
	if body.CustomRules != nil {
		partial["firewall"] = map[string]any{"custom_rules": body.CustomRules}
	}
	if body.OpenSsh != nil {
		partial["openssh_server"] = body.OpenSsh
	}
	if len(partial) > 0 && !body.DryRun {
		if err := s.cfgMgr.SaveLocalOverride(partial); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	if err := s.runner.ApplyFirewallAndSsh(ctx, body.DryRun); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Aturan Windows Firewall & OpenSSH berhasil diterapkan!"})
}

func (s *Server) handleDisableSsh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		DryRun bool `json:"dry_run"`
	}
	_ = decodeBody(r, &body)

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if err := s.runner.DisableSsh(ctx, body.DryRun); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "OpenSSH Server berhasil dinonaktifkan!"})
}

func (s *Server) handleApplyWhitelist(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		WhitelistedApps []any `json:"whitelisted_apps"`
		DryRun          bool  `json:"dry_run"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Payload tidak valid: "+err.Error())
		return
	}
	if body.WhitelistedApps != nil && !body.DryRun {
		if err := s.cfgMgr.SaveLocalOverride(map[string]any{
			"whitelisted_apps": body.WhitelistedApps,
		}); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	if err := s.runner.ApplyWhitelistApps(ctx, body.DryRun); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Whitelist Aplikasi berhasil diterapkan ke Operator RestrictRun, Defender CFA, & Firewall!"})
}

func (s *Server) handleApplyUtility(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var req engine.UtilityTweaksRequest
	if err := decodeBody(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Payload tidak valid: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	if err := s.runner.ApplyUtilityTweaks(ctx, req); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Optimasi & Utility berhasil diterapkan!"})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		Username string `json:"username"`
		FullName string `json:"full_name"`
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Payload tidak valid.")
		return
	}
	if strings.TrimSpace(body.Username) == "" || len(body.Password) < 6 {
		writeJSONError(w, http.StatusBadRequest, "Username wajib diisi dan password minimal 6 karakter.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	res, err := s.runner.CreateUser(ctx, strings.TrimSpace(body.Username), strings.TrimSpace(body.FullName), body.Role, body.Password)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": res.Success, "message": res.Message})
}

func (s *Server) handleRenameUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		CurrentUsername string `json:"current_username"`
		NewUsername     string `json:"new_username"`
		NewFullName     string `json:"new_full_name"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Payload tidak valid.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 1*time.Minute)
	defer cancel()
	res, err := s.runner.RenameUser(ctx, body.CurrentUsername, strings.TrimSpace(body.NewUsername), strings.TrimSpace(body.NewFullName))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": res.Success, "message": res.Message})
}

func (s *Server) handleChangeUserRole(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		Username string `json:"username"`
		NewRole  string `json:"new_role"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Payload tidak valid.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	res, err := s.runner.ChangeUserRole(ctx, body.Username, body.NewRole)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": res.Success, "message": res.Message})
}

func (s *Server) handleResetUserPassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Payload tidak valid.")
		return
	}
	if len(body.Password) < 6 {
		writeJSONError(w, http.StatusBadRequest, "Password baru minimal 6 karakter.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 1*time.Minute)
	defer cancel()
	res, err := s.runner.ResetUserPassword(ctx, body.Username, body.Password)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": res.Success, "message": res.Message})
}

func (s *Server) handleToggleUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		Username string `json:"username"`
		Enable   bool   `json:"enable"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Payload tidak valid.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 1*time.Minute)
	defer cancel()
	res, err := s.runner.ToggleUserEnabled(ctx, body.Username, body.Enable)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": res.Success, "message": res.Message})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		Username      string `json:"username"`
		RemoveProfile bool   `json:"remove_profile"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Payload tidak valid.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	res, err := s.runner.DeleteUser(ctx, body.Username, body.RemoveProfile)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": res.Success, "message": res.Message})
}

func (s *Server) handleCreateSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		Reason string `json:"reason"`
		DryRun bool   `json:"dry_run"`
	}
	_ = decodeBody(r, &body)

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	if err := s.runner.CreateSnapshot(ctx, body.Reason, body.DryRun); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Backup Snapshot berhasil dibuat!"})
}

func (s *Server) handleRestoreSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		BackupPath string `json:"backup_path"`
		DryRun     bool   `json:"dry_run"`
	}
	if err := decodeBody(r, &body); err != nil || strings.TrimSpace(body.BackupPath) == "" {
		writeJSONError(w, http.StatusBadRequest, "Folder snapshot tidak dipilih.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	if err := s.runner.RestoreSnapshot(ctx, body.BackupPath, body.DryRun); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Exact Restore Snapshot selesai! Disarankan restart PC."})
}

func (s *Server) handleFactoryRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		DryRun bool `json:"dry_run"`
	}
	_ = decodeBody(r, &body)

	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Minute)
	defer cancel()
	if err := s.runner.FactoryRollback(ctx, body.DryRun); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Reset Total ke Default Windows selesai!"})
}

func (s *Server) handleLogsStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming SSE tidak didukung", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := s.runner.Subscribe()
	defer s.runner.Unsubscribe(ch)

	// Send initial heartbeat
	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case entry := <-ch:
			b, err := json.Marshal(entry)
			if err == nil {
				_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
				flusher.Flush()
			}
		case <-ticker.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) handleLogsClear(w http.ResponseWriter, r *http.Request) {
	s.runner.ClearLogs()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleBrowseExe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	selected, err := engine.OpenExeFileDialog()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"path": selected,
	})
}

func (s *Server) handleOpenFolder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	var body struct {
		Target string `json:"target"` // "logs", "backups", "root"
	}
	_ = decodeBody(r, &body)

	dir := s.cfgMgr.BaseDir()
	switch body.Target {
	case "logs":
		dir = filepath.Join(s.cfgMgr.BaseDir(), "logs")
	case "backups":
		dir = filepath.Join(s.cfgMgr.BaseDir(), "backups")
	}
	if err := engine.OpenFolderInExplorer(dir); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "dir": dir})
}

func (s *Server) handleVersionStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": s.checker.Status(),
	})
}

func (s *Server) handleVersionCheck(w http.ResponseWriter, r *http.Request) {
	st := s.checker.CheckNow()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"status": st,
	})
}

func (s *Server) handleVersionApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	st := s.checker.CheckNow()
	if st.State != "update_available" {
		writeJSONError(w, http.StatusBadRequest, "Tidak ada pembaruan baru yang tersedia saat ini.")
		return
	}
	s.runner.RecordLog("INFO", fmt.Sprintf("Mengunduh & memverifikasi SHA-256 update v%s...", st.LatestVersion))
	newExe, err := updater.ApplySelfUpdate(st.ExeURL, st.ExeSHA256)
	if err != nil {
		s.runner.RecordLog("ERROR", "Self-update gagal: "+err.Error())
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.runner.RecordLog("OK", "Update v"+st.LatestVersion+" terverifikasi SHA-256! Memulai ulang aplikasi...")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "Update berhasil dipasang! Aplikasi sedang restart otomatis...",
	})

	if s.onSelfUpdate != nil {
		go func() {
			time.Sleep(500 * time.Millisecond)
			s.onSelfUpdate(newExe)
		}()
	}
}

func (s *Server) handleQuit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "Gunakan metode POST.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "Windows Security Toolkit ditutup.",
	})
	if s.onQuit != nil {
		go func() {
			time.Sleep(300 * time.Millisecond)
			s.onQuit()
		}()
	}
}
