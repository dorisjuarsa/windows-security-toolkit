package engine

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	toolkitassets "github.com/dorisjuarsa/windows-security-toolkit"
)

const (
	jsonStartMarker = "__WCH_JSON_START__"
	logLinePrefix   = "__WCH_LOG__|"
	maxLogHistory   = 1200
)

// LogEntry represents one structured line in the real-time execution log.
type LogEntry struct {
	ID        int64  `json:"id"`
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

// Runner orchestrates the embedded PowerShell 5.1 security engine modules.
type Runner struct {
	baseDir    string
	scriptsDir string
	configPath string

	hiveMu sync.RWMutex // prevents concurrent NTUSER.DAT mount collisions
	jobMu  sync.Mutex   // ensures 1 mutating job at a time
	busy   bool
	jobLbl string
	busyMu sync.RWMutex

	logMu       sync.RWMutex
	logSeq      int64
	logHistory  []LogEntry
	subscribers map[chan LogEntry]struct{}
}

// NewRunner creates a Runner for baseDir and synchronizes embedded PS1 scripts.
func NewRunner(baseDir string) (*Runner, error) {
	if err := SyncEmbeddedAssets(baseDir); err != nil {
		return nil, err
	}
	return &Runner{
		baseDir:     baseDir,
		scriptsDir:  filepath.Join(baseDir, "scripts"),
		configPath:  filepath.Join(baseDir, "config.json"),
		subscribers: make(map[chan LogEntry]struct{}),
	}, nil
}

// SyncEmbeddedAssets extracts canonical embedded .ps1 scripts, config.json, and docs into baseDir.
// Existing config.local.json, logs/, and backups/ are NEVER overwritten or deleted.
func SyncEmbeddedAssets(baseDir string) error {
	scriptsDir := filepath.Join(baseDir, "scripts")
	for _, dir := range []string{
		baseDir,
		scriptsDir,
		filepath.Join(baseDir, "logs"),
		filepath.Join(baseDir, "backups"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("gagal membuat folder %s: %w", dir, err)
		}
	}

	// 1. Sync all embedded PowerShell 5.1 modules into baseDir/scripts/
	entries, err := fs.ReadDir(toolkitassets.EmbeddedFiles, "win-client-hardening/scripts")
	if err != nil {
		return fmt.Errorf("gagal membaca embedded scripts: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".ps1") {
			continue
		}
		data, err := toolkitassets.EmbeddedFiles.ReadFile("win-client-hardening/scripts/" + e.Name())
		if err != nil {
			return fmt.Errorf("gagal membaca embedded %s: %w", e.Name(), err)
		}
		dst := filepath.Join(scriptsDir, e.Name())
		if err := writeIfChanged(dst, data, 0o644); err != nil {
			return fmt.Errorf("gagal menyinkronkan %s: %w", dst, err)
		}
	}

	// 2. Sync base template files (NEVER touch config.local.json!)
	baseFiles := []string{"config.json", "config.local.example.json", "CHANGELOG.md"}
	for _, name := range baseFiles {
		data, err := toolkitassets.EmbeddedFiles.ReadFile("win-client-hardening/" + name)
		if err != nil {
			continue
		}
		dst := filepath.Join(baseDir, name)
		_ = writeIfChanged(dst, data, 0o644)
	}

	return nil
}

func writeIfChanged(path string, content []byte, perm os.FileMode) error {
	if old, err := os.ReadFile(path); err == nil {
		hOld := sha256.Sum256(old)
		hNew := sha256.Sum256(content)
		if bytes.Equal(hOld[:], hNew[:]) {
			return nil
		}
	}
	return os.WriteFile(path, content, perm)
}

// BaseDir returns the root toolkit directory.
func (r *Runner) BaseDir() string {
	return r.baseDir
}

// RecordLog appends a structured log entry and fans it out to all SSE clients.
func (r *Runner) RecordLog(level, message string) {
	lvl := strings.ToUpper(strings.TrimSpace(level))
	if lvl == "" {
		lvl = "INFO"
	}
	msg := strings.TrimSpace(message)
	if msg == "" {
		return
	}

	r.logMu.Lock()
	r.logSeq++
	entry := LogEntry{
		ID:        r.logSeq,
		Timestamp: time.Now().Format("15:04:05"),
		Level:     lvl,
		Message:   msg,
	}
	r.logHistory = append(r.logHistory, entry)
	if len(r.logHistory) > maxLogHistory {
		r.logHistory = r.logHistory[len(r.logHistory)-maxLogHistory:]
	}
	subs := make([]chan LogEntry, 0, len(r.subscribers))
	for ch := range r.subscribers {
		subs = append(subs, ch)
	}
	r.logMu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- entry:
		default:
		}
	}
}

// LogHistory returns a copy of recent log entries.
func (r *Runner) LogHistory() []LogEntry {
	r.logMu.RLock()
	defer r.logMu.RUnlock()
	out := make([]LogEntry, len(r.logHistory))
	copy(out, r.logHistory)
	return out
}

// ClearLogs empties the in-memory log view (disk log files remain intact).
func (r *Runner) ClearLogs() {
	r.logMu.Lock()
	r.logHistory = nil
	r.logMu.Unlock()
}

// Subscribe creates a buffered channel for real-time SSE log events.
func (r *Runner) Subscribe() chan LogEntry {
	ch := make(chan LogEntry, 128)
	r.logMu.Lock()
	r.subscribers[ch] = struct{}{}
	r.logMu.Unlock()
	return ch
}

// Unsubscribe removes a previously registered SSE channel.
func (r *Runner) Unsubscribe(ch chan LogEntry) {
	r.logMu.Lock()
	delete(r.subscribers, ch)
	r.logMu.Unlock()
}

// BusyState reports whether a mutating PowerShell job is currently running.
func (r *Runner) BusyState() (bool, string) {
	r.busyMu.RLock()
	defer r.busyMu.RUnlock()
	return r.busy, r.jobLbl
}

func (r *Runner) tryBeginJob(label string) (func(), error) {
	if !r.jobMu.TryLock() {
		_, cur := r.BusyState()
		return nil, fmt.Errorf("sedang menjalankan proses lain (%s), tunggu hingga selesai", cur)
	}
	r.hiveMu.Lock()
	r.busyMu.Lock()
	r.busy = true
	r.jobLbl = label
	r.busyMu.Unlock()

	return func() {
		r.busyMu.Lock()
		r.busy = false
		r.jobLbl = ""
		r.busyMu.Unlock()
		r.hiveMu.Unlock()
		r.jobMu.Unlock()
	}, nil
}

// psPreamble creates the common PowerShell 5.1 header that forces UTF-8 output
// and dot-sources all toolkit engine scripts cleanly.
func (r *Runner) psPreamble(loadAll bool) string {
	escScripts := psEscapeSingle(r.scriptsDir)
	escCfg := psEscapeSingle(r.configPath)

	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Continue'\n")
	b.WriteString("$ProgressPreference = 'SilentlyContinue'\n")
	b.WriteString("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n")
	b.WriteString("$OutputEncoding = [System.Text.Encoding]::UTF8\n")
	b.WriteString(fmt.Sprintf("$WchScriptsDir = '%s'\n", escScripts))
	b.WriteString(fmt.Sprintf("$WchConfigPath = '%s'\n", escCfg))
	b.WriteString("$WchStreamCb = { param($msg, $lvl) if ([string]::IsNullOrEmpty($lvl)) { $lvl = 'INFO' }; Write-Output ('__WCH_LOG__|' + $lvl + '|' + ($msg -replace \"`r|`n\", ' ')) }\n")

	mods := []string{
		"usb_control.ps1",
		"chrome_policy.ps1",
		"ssh_control.ps1",
		"scan_system.ps1",
		"snapshot_manager.ps1",
		"user_manager.ps1",
		"apply_hardening.ps1",
		"rollback.ps1",
		"utility_tweak.ps1",
	}
	if !loadAll {
		mods = []string{"chrome_policy.ps1", "usb_control.ps1", "ssh_control.ps1", "scan_system.ps1", "snapshot_manager.ps1", "user_manager.ps1", "apply_hardening.ps1", "utility_tweak.ps1"}
	}
	for _, m := range mods {
		b.WriteString(fmt.Sprintf(". (Join-Path $WchScriptsDir '%s')\n", m))
	}
	return b.String()
}

func encodePowerShellCommand(script string) string {
	u16 := utf16.Encode([]rune(script))
	buf := make([]byte, len(u16)*2)
	for i, v := range u16 {
		buf[i*2] = byte(v)
		buf[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func psEscapeSingle(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

func (r *Runner) execPowerShellJSON(ctx context.Context, body string, extraEnv []string) (json.RawMessage, error) {
	fullScript := r.psPreamble(false) + "\n" + body
	encoded := encodePowerShellCommand(fullScript)

	cmd := exec.CommandContext(ctx, "powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-OutputFormat", "Text",
		"-ExecutionPolicy", "Bypass",
		"-EncodedCommand", encoded,
	)
	cmd.Dir = r.baseDir
	configureCmdWindow(cmd)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	outStr := stdout.String()

	idx := strings.Index(outStr, jsonStartMarker)
	if idx >= 0 {
		payload := strings.TrimSpace(outStr[idx+len(jsonStartMarker):])
		if nl := strings.IndexAny(payload, "\r\n"); nl >= 0 {
			// JSON is compressed on one line, but allow multiline just in case
			first := strings.TrimSpace(payload[:nl])
			if json.Valid([]byte(first)) {
				return json.RawMessage(first), nil
			}
		}
		if json.Valid([]byte(payload)) {
			return json.RawMessage(payload), nil
		}
	}

	errDetail := strings.TrimSpace(stderr.String())
	if errDetail == "" {
		errDetail = strings.TrimSpace(outStr)
	}
	if err != nil {
		return nil, fmt.Errorf("eksekusi PowerShell gagal: %v (%s)", err, errDetail)
	}
	return nil, fmt.Errorf("output JSON dari PowerShell tidak ditemukan: %s", errDetail)
}

func (r *Runner) execPowerShellStream(ctx context.Context, body string, extraEnv []string) (json.RawMessage, error) {
	fullScript := r.psPreamble(true) + "\n" + body
	encoded := encodePowerShellCommand(fullScript)

	cmd := exec.CommandContext(ctx, "powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-OutputFormat", "Text",
		"-ExecutionPolicy", "Bypass",
		"-EncodedCommand", encoded,
	)
	cmd.Dir = r.baseDir
	configureCmdWindow(cmd)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return nil, err
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("gagal menjalankan powershell.exe: %w", err)
	}

	var jsonOut json.RawMessage
	var jsonMu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		scanner := bufio.NewScanner(stdoutPipe)
		scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, logLinePrefix) {
				rest := strings.TrimPrefix(line, logLinePrefix)
				parts := strings.SplitN(rest, "|", 2)
				if len(parts) == 2 {
					r.RecordLog(parts[0], parts[1])
				} else {
					r.RecordLog("INFO", rest)
				}
				continue
			}
			if strings.HasPrefix(line, jsonStartMarker) {
				raw := strings.TrimSpace(strings.TrimPrefix(line, jsonStartMarker))
				if json.Valid([]byte(raw)) {
					jsonMu.Lock()
					jsonOut = json.RawMessage(raw)
					jsonMu.Unlock()
				}
				continue
			}
			trimmed := strings.TrimSpace(line)
			if trimmed != "" {
				r.RecordLog("INFO", trimmed)
			}
		}
	}()

	var stderrLines []string
	go func() {
		defer wg.Done()
		scanner := bufio.NewScanner(stderrPipe)
		scanner.Buffer(make([]byte, 0, 16*1024), 512*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || line == "#< CLIXML" || strings.HasPrefix(line, "<Objs ") {
				continue
			}
			stderrLines = append(stderrLines, line)
			r.RecordLog("WARN", line)
		}
	}()

	wg.Wait()
	waitErr := cmd.Wait()
	if waitErr != nil {
		return jsonOut, fmt.Errorf("proses PowerShell berhenti dengan error: %v (%s)", waitErr, strings.Join(stderrLines, "; "))
	}
	return jsonOut, nil
}

// GetLiveState collects full system info, live hardening state, users, utility state,
// snapshots, and whitelisted app existence in one fast PowerShell invocation.
func (r *Runner) GetLiveState(ctx context.Context) (json.RawMessage, error) {
	r.hiveMu.RLock()
	defer r.hiveMu.RUnlock()

	script := `
$sysInfo  = Get-SystemEnvironmentInfo
$live     = Get-LiveSystemState
$users    = @(Get-LocalUsersDetailed -ExcludeBuiltIn)
$util     = Get-UtilityTweakLiveState
$snaps    = @(Get-AvailableBackupSnapshots)
$sshSt    = $null
try { $sshSt = Get-SshServerStatus } catch {}
$chrSt    = Get-ChromePolicyStatus
$usbSt    = Get-UsbStorageStatus
$cfg      = Get-HardeningConfig -Path $WchConfigPath
$appExist = @{}
if ($null -ne $cfg.whitelisted_apps) {
    foreach ($app in @($cfg.whitelisted_apps)) {
        if ($null -ne $app.paths) {
            foreach ($p in @($app.paths)) {
                $ps = [string]$p
                if ($ps -ne "" -and -not $appExist.ContainsKey($ps)) {
                    $appExist[$ps] = [bool](Test-Path $ps)
                }
            }
        }
    }
}
$payload = [PSCustomObject]@{
    sys_info   = $sysInfo
    live_state = $live
    users      = $users
    utility    = $util
    snapshots  = $snaps
    ssh_status = $sshSt
    chrome     = $chrSt
    usb        = $usbSt
    app_exists = $appExist
}
Write-Output ('__WCH_JSON_START__' + ($payload | ConvertTo-Json -Depth 8 -Compress))
`
	return r.execPowerShellJSON(ctx, script, nil)
}

// GetUtilityState runs a quick live scan specifically for Tab Optimasi & Utility.
func (r *Runner) GetUtilityState(ctx context.Context) (json.RawMessage, error) {
	r.hiveMu.RLock()
	defer r.hiveMu.RUnlock()

	script := `
$util = Get-UtilityTweakLiveState
Write-Output ('__WCH_JSON_START__' + ($util | ConvertTo-Json -Depth 5 -Compress))
`
	return r.execPowerShellJSON(ctx, script, nil)
}

// ApplyHardeningRequest defines options for Tab 1 (Hardening Utama).
type ApplyHardeningRequest struct {
	SkipModules   []string `json:"skip_modules"`
	UsbMode       string   `json:"usb_mode"`
	ListApplyMode string   `json:"list_apply_mode"`
	DryRun        bool     `json:"dry_run"`
}

// ApplyHardening executes Invoke-HardeningAll with real-time log streaming.
func (r *Runner) ApplyHardening(ctx context.Context, req ApplyHardeningRequest) error {
	done, err := r.tryBeginJob("Terapkan Hardening Utama")
	if err != nil {
		return err
	}
	defer done()

	listMode := "Merge"
	if strings.EqualFold(req.ListApplyMode, "Replace") {
		listMode = "Replace"
	}
	usbMode := strings.TrimSpace(req.UsbMode)
	if usbMode == "" {
		usbMode = "Disable"
	}

	skipItems := make([]string, 0, len(req.SkipModules))
	for _, s := range req.SkipModules {
		s = strings.TrimSpace(s)
		if s != "" {
			skipItems = append(skipItems, "'"+psEscapeSingle(s)+"'")
		}
	}
	skipExpr := "@(" + strings.Join(skipItems, ",") + ")"
	dryFlag := "$false"
	if req.DryRun {
		dryFlag = "$true"
	}

	script := fmt.Sprintf(`
$ok = Invoke-HardeningAll -ConfigFilePath $WchConfigPath -DryRun:%s -SkipModules %s -OverrideUsbMode '%s' -OverrideChromeMode 'whitelist_only' -ListApplyMode '%s' -Callback $WchStreamCb
Write-Output ('__WCH_JSON_START__' + (@{ ok = [bool]$ok } | ConvertTo-Json -Compress))
`, dryFlag, skipExpr, psEscapeSingle(usbMode), listMode)

	_, err = r.execPowerShellStream(ctx, script, nil)
	return err
}

// ApplyUsb executes USB Storage & MTP policy with automatic fail-safe backup.
func (r *Runner) ApplyUsb(ctx context.Context, mode string, blockMtp, dryRun bool) error {
	done, err := r.tryBeginJob("Kebijakan USB Storage")
	if err != nil {
		return err
	}
	defer done()

	if mode != "Disable" && mode != "ReadOnly" && mode != "Enable" {
		return errors.New("mode USB tidak valid")
	}

	script := fmt.Sprintf(`
$isDry = $%t
$m = '%s'
$mtp = $%t
if (-not $isDry) {
    $snap = New-SystemBackupSnapshot -Reason ("Kebijakan USB -> " + $m + " (MTP=" + $mtp + ")") -Callback $WchStreamCb
    if (-not $snap.Success) { throw "FAIL-SAFE: Backup gagal dibuat, perubahan USB dibatalkan." }
}
$ok = Set-UsbStoragePolicy -Mode $m -BlockMobileMtp:$mtp -DryRun:$isDry -LogCallback $WchStreamCb
if (-not $ok) { throw "Gagal menerapkan kebijakan USB." }
`, dryRun, mode, blockMtp)

	_, err = r.execPowerShellStream(ctx, script, nil)
	return err
}

// ApplyChrome executes Per-Role Operator Chrome & Edge policy (Service stays 100% free).
func (r *Runner) ApplyChrome(ctx context.Context, listMode string, dryRun bool) error {
	done, err := r.tryBeginJob("Kebijakan Browser Chrome & Edge")
	if err != nil {
		return err
	}
	defer done()

	if !strings.EqualFold(listMode, "Replace") {
		listMode = "Merge"
	} else {
		listMode = "Replace"
	}

	script := fmt.Sprintf(`
$isDry = $%t
$lm = '%s'
$cfg = Get-HardeningConfig -Path $WchConfigPath
if (-not $isDry) {
    $snap = New-SystemBackupSnapshot -Reason ("Kebijakan Browser Whitelist-Only (" + $lm + ")") -Callback $WchStreamCb
    if (-not $snap.Success) { throw "FAIL-SAFE: Backup gagal dibuat, perubahan Browser dibatalkan." }
}
$ok = Set-ChromePolicy -ChromeConfig $cfg.chrome_policy -ApplyMode $lm -DryRun:$isDry -LogCallback $WchStreamCb
if (-not $ok) { throw "Gagal menerapkan kebijakan Browser." }
`, dryRun, listMode)

	_, err = r.execPowerShellStream(ctx, script, nil)
	return err
}

// ResetChrome removes Chrome & Edge policies from HKLM and all user hives.
func (r *Runner) ResetChrome(ctx context.Context, dryRun bool) error {
	done, err := r.tryBeginJob("Hapus Kebijakan Browser")
	if err != nil {
		return err
	}
	defer done()

	script := fmt.Sprintf(`
$isDry = $%t
if (-not $isDry) {
    $snap = New-SystemBackupSnapshot -Reason "Sebelum Hapus Kebijakan Browser" -Callback $WchStreamCb
    if (-not $snap.Success) { throw "FAIL-SAFE: Backup gagal dibuat." }
}
$ok = Reset-ChromePolicy -DryRun:$isDry -LogCallback $WchStreamCb
if (-not $ok) { throw "Gagal mereset kebijakan Browser." }
`, dryRun)

	_, err = r.execPowerShellStream(ctx, script, nil)
	return err
}

// ApplyFirewallAndSsh applies Firewall rules + OpenSSH policy from current Dual JSON config.
func (r *Runner) ApplyFirewallAndSsh(ctx context.Context, dryRun bool) error {
	done, err := r.tryBeginJob("Terapkan Firewall & OpenSSH")
	if err != nil {
		return err
	}
	defer done()

	script := fmt.Sprintf(`
$isDry = $%t
$cfg = Get-HardeningConfig -Path $WchConfigPath
if (-not $isDry) {
    $snap = New-SystemBackupSnapshot -Reason "Sebelum Terapkan Firewall & OpenSSH" -Callback $WchStreamCb
    if (-not $snap.Success) { throw "FAIL-SAFE: Backup gagal dibuat." }
}
Invoke-FirewallHardening -Config $cfg -DryRun:$isDry -Callback $WchStreamCb
$fallbackAdm = "Service"
if ($null -ne $cfg.admin_account -and $null -ne $cfg.admin_account.username) { $fallbackAdm = $cfg.admin_account.username }
Set-SshServerPolicy -SshConfig $cfg.openssh_server -FallbackAdminUser $fallbackAdm -DryRun:$isDry -LogCallback $WchStreamCb | Out-Null
`, dryRun)

	_, err = r.execPowerShellStream(ctx, script, nil)
	return err
}

// DisableSsh stops and disables OpenSSH Server.
func (r *Runner) DisableSsh(ctx context.Context, dryRun bool) error {
	done, err := r.tryBeginJob("Nonaktifkan OpenSSH")
	if err != nil {
		return err
	}
	defer done()

	script := fmt.Sprintf(`
$isDry = $%t
if (-not $isDry) {
    $snap = New-SystemBackupSnapshot -Reason "Sebelum Nonaktifkan OpenSSH" -Callback $WchStreamCb
    if (-not $snap.Success) { throw "FAIL-SAFE: Backup gagal dibuat." }
}
Disable-SshServerPolicy -DryRun:$isDry -LogCallback $WchStreamCb | Out-Null
`, dryRun)

	_, err = r.execPowerShellStream(ctx, script, nil)
	return err
}

// ApplyWhitelistApps updates Operator RestrictRun, Defender CFA, and Firewall rules.
func (r *Runner) ApplyWhitelistApps(ctx context.Context, dryRun bool) error {
	done, err := r.tryBeginJob("Terapkan Whitelist Aplikasi")
	if err != nil {
		return err
	}
	defer done()

	script := fmt.Sprintf(`
$isDry = $%t
$cfg = Get-HardeningConfig -Path $WchConfigPath
$sys = Get-SystemEnvironmentInfo
if (-not $isDry) {
    $snap = New-SystemBackupSnapshot -Reason "Sebelum Terapkan Whitelist Aplikasi (RestrictRun + CFA + FW)" -Callback $WchStreamCb
    if (-not $snap.Success) { throw "FAIL-SAFE: Backup gagal dibuat." }
}
Invoke-ApplyOperatorPolicyToAllOperators -Config $cfg -DryRun:$isDry -Callback $WchStreamCb
Invoke-DefenderAndWhitelistHardening -Config $cfg -SysInfo $sys -DryRun:$isDry -Callback $WchStreamCb
Invoke-FirewallHardening -Config $cfg -DryRun:$isDry -Callback $WchStreamCb
`, dryRun)

	_, err = r.execPowerShellStream(ctx, script, nil)
	return err
}

// UtilityTweaksRequest holds the 8 options for Tab Optimasi & Utility.
type UtilityTweaksRequest struct {
	DisableAnimations       bool `json:"disable_animations"`
	HideTaskbarSearch       bool `json:"hide_taskbar_search"`
	DisableNewsWidgets      bool `json:"disable_news_widgets"`
	DisableBingSearch       bool `json:"disable_bing_search"`
	DisableTipsAds          bool `json:"disable_tips_ads"`
	DisableGameBarDvr       bool `json:"disable_game_bar_dvr"`
	OptimizeNetworkPrinters bool `json:"optimize_network_printers"`
	PreventSleep            bool `json:"prevent_sleep"`
	DisplayTimeoutMinutes   int  `json:"display_timeout_minutes"`
	RestartExplorer         bool `json:"restart_explorer"`
	DryRun                  bool `json:"dry_run"`
}

// ApplyUtilityTweaks applies the 8 RAM, Network Printer & Anti-Sleep optimizations.
func (r *Runner) ApplyUtilityTweaks(ctx context.Context, req UtilityTweaksRequest) error {
	done, err := r.tryBeginJob("Terapkan Optimasi & Utility")
	if err != nil {
		return err
	}
	defer done()

	dispMin := req.DisplayTimeoutMinutes
	if dispMin < 0 || dispMin > 240 {
		dispMin = 10
	}

	script := fmt.Sprintf(`
$isDry = $%t
if (-not $isDry) {
    $snap = New-SystemBackupSnapshot -Reason "Sebelum Terapkan Optimasi & Utility" -Callback $WchStreamCb
    if (-not $snap.Success) { throw "FAIL-SAFE: Backup gagal dibuat." }
}
$ok = Set-UtilityTweaks -DisableAnimations:$%t -HideTaskbarSearch:$%t -DisableNewsWidgets:$%t -DisableBingSearch:$%t -DisableTipsAds:$%t -DisableGameBarDvr:$%t -OptimizeNetworkPrinters:$%t -PreventSleep:$%t -DisplayTimeoutMinutes %d -RestartExplorer:$%t -DryRun:$isDry -Callback $WchStreamCb
if (-not $ok) { throw "Gagal menerapkan sebagian optimasi." }
`, req.DryRun, req.DisableAnimations, req.HideTaskbarSearch, req.DisableNewsWidgets,
		req.DisableBingSearch, req.DisableTipsAds, req.DisableGameBarDvr,
		req.OptimizeNetworkPrinters, req.PreventSleep, dispMin, req.RestartExplorer)

	_, err = r.execPowerShellStream(ctx, script, nil)
	return err
}

// UserActionResult mirrors the result hashtable returned by user_manager.ps1.
type UserActionResult struct {
	Success bool   `json:"Success"`
	Message string `json:"Message"`
}

func parseUserResult(raw json.RawMessage) (UserActionResult, error) {
	var res UserActionResult
	if len(raw) == 0 {
		return res, errors.New("tidak ada respons dari modul manajemen user")
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return res, err
	}
	return res, nil
}

// CreateUser creates a new Service or Operator local account (passing password securely via env var).
func (r *Runner) CreateUser(ctx context.Context, username, fullName, role, password string) (UserActionResult, error) {
	done, err := r.tryBeginJob("Tambah User Baru: " + username)
	if err != nil {
		return UserActionResult{}, err
	}
	defer done()

	if role != "Service" && role != "Operator" {
		return UserActionResult{}, errors.New("role wajib 'Service' atau 'Operator'")
	}

	script := fmt.Sprintf(`
$pwRaw = $env:WCH_PASS_1
$env:WCH_PASS_1 = ""
$sec = ConvertTo-SecureString -String $pwRaw -AsPlainText -Force
$pwRaw = ""
$res = New-ManagedLocalUser -Username '%s' -Password $sec -FullName '%s' -Role '%s' -Callback $WchStreamCb
if ($res.Success -and '%s' -eq 'Operator') {
    $cfg = Get-HardeningConfig -Path $WchConfigPath
    Invoke-ApplyOperatorPolicyToAllOperators -Config $cfg -OnlyUsername '%s' -Callback $WchStreamCb
    if ($cfg.modules.enable_chrome_policy -eq $true -and $null -ne $cfg.chrome_policy) {
        Set-ChromePolicy -ChromeConfig $cfg.chrome_policy -ApplyMode 'Merge' -OnlyUsername '%s' -LogCallback $WchStreamCb | Out-Null
    }
}
Write-Output ('__WCH_JSON_START__' + ($res | ConvertTo-Json -Compress))
`, psEscapeSingle(username), psEscapeSingle(fullName), role, role, psEscapeSingle(username), psEscapeSingle(username))

	raw, err := r.execPowerShellStream(ctx, script, []string{"WCH_PASS_1=" + password})
	if err != nil {
		return UserActionResult{}, err
	}
	return parseUserResult(raw)
}

// RenameUser updates Full Name and/or Username safely.
func (r *Runner) RenameUser(ctx context.Context, currentUser, newUsername, newFullName string) (UserActionResult, error) {
	done, err := r.tryBeginJob("Rename User: " + currentUser)
	if err != nil {
		return UserActionResult{}, err
	}
	defer done()

	script := fmt.Sprintf(`
$res = Rename-ManagedLocalUser -CurrentUsername '%s' -NewUsername '%s' -NewFullName '%s' -Callback $WchStreamCb
Write-Output ('__WCH_JSON_START__' + ($res | ConvertTo-Json -Compress))
`, psEscapeSingle(currentUser), psEscapeSingle(newUsername), psEscapeSingle(newFullName))

	raw, err := r.execPowerShellStream(ctx, script, nil)
	if err != nil {
		return UserActionResult{}, err
	}
	return parseUserResult(raw)
}

// ChangeUserRole switches between Service and Operator and syncs RestrictRun, SRP & Chrome/Edge policy.
func (r *Runner) ChangeUserRole(ctx context.Context, username, newRole string) (UserActionResult, error) {
	done, err := r.tryBeginJob("Ganti Role User: " + username)
	if err != nil {
		return UserActionResult{}, err
	}
	defer done()

	if newRole != "Service" && newRole != "Operator" {
		return UserActionResult{}, errors.New("role target wajib 'Service' atau 'Operator'")
	}

	script := fmt.Sprintf(`
$res = Set-ManagedLocalUserRole -Username '%s' -NewRole '%s' -Callback $WchStreamCb
if ($res.Success) {
    $cfg = Get-HardeningConfig -Path $WchConfigPath
    if ('%s' -eq 'Operator') {
        Invoke-ApplyOperatorPolicyToAllOperators -Config $cfg -OnlyUsername '%s' -Callback $WchStreamCb
        if ($cfg.modules.enable_chrome_policy -eq $true -and $null -ne $cfg.chrome_policy) {
            Set-ChromePolicy -ChromeConfig $cfg.chrome_policy -ApplyMode 'Merge' -OnlyUsername '%s' -LogCallback $WchStreamCb | Out-Null
        }
    } else {
        Clear-OperatorUserHivePolicy -Username '%s' -Callback $WchStreamCb
        Clear-UserBrowserPolicy -Username '%s' -LogCallback $WchStreamCb | Out-Null
        Sync-OperatorProfileSrpRules -Config $cfg -Callback $WchStreamCb
    }
}
Write-Output ('__WCH_JSON_START__' + ($res | ConvertTo-Json -Compress))
`, psEscapeSingle(username), newRole, newRole, psEscapeSingle(username), psEscapeSingle(username), psEscapeSingle(username), psEscapeSingle(username))

	raw, err := r.execPowerShellStream(ctx, script, nil)
	if err != nil {
		return UserActionResult{}, err
	}
	return parseUserResult(raw)
}

// ResetUserPassword updates password via secure environment variable.
func (r *Runner) ResetUserPassword(ctx context.Context, username, newPassword string) (UserActionResult, error) {
	done, err := r.tryBeginJob("Reset Password: " + username)
	if err != nil {
		return UserActionResult{}, err
	}
	defer done()

	script := fmt.Sprintf(`
$pwRaw = $env:WCH_PASS_1
$env:WCH_PASS_1 = ""
$sec = ConvertTo-SecureString -String $pwRaw -AsPlainText -Force
$pwRaw = ""
$res = Set-ManagedLocalUserPassword -Username '%s' -NewPassword $sec -Callback $WchStreamCb
Write-Output ('__WCH_JSON_START__' + ($res | ConvertTo-Json -Compress))
`, psEscapeSingle(username))

	raw, err := r.execPowerShellStream(ctx, script, []string{"WCH_PASS_1=" + newPassword})
	if err != nil {
		return UserActionResult{}, err
	}
	return parseUserResult(raw)
}

// ToggleUserEnabled enables or disables a local user account.
func (r *Runner) ToggleUserEnabled(ctx context.Context, username string, enable bool) (UserActionResult, error) {
	done, err := r.tryBeginJob("Ubah Status User: " + username)
	if err != nil {
		return UserActionResult{}, err
	}
	defer done()

	script := fmt.Sprintf(`
$res = Set-ManagedLocalUserEnabled -Username '%s' -Enable $%t -Callback $WchStreamCb
Write-Output ('__WCH_JSON_START__' + ($res | ConvertTo-Json -Compress))
`, psEscapeSingle(username), enable)

	raw, err := r.execPowerShellStream(ctx, script, nil)
	if err != nil {
		return UserActionResult{}, err
	}
	return parseUserResult(raw)
}

// DeleteUser removes a local account (and optionally its profile folder) and syncs SRP.
func (r *Runner) DeleteUser(ctx context.Context, username string, removeProfile bool) (UserActionResult, error) {
	done, err := r.tryBeginJob("Hapus User: " + username)
	if err != nil {
		return UserActionResult{}, err
	}
	defer done()

	script := fmt.Sprintf(`
$res = Remove-ManagedLocalUser -Username '%s' -RemoveProfile:$%t -Callback $WchStreamCb
if ($res.Success) {
    $cfg = Get-HardeningConfig -Path $WchConfigPath
    Sync-OperatorProfileSrpRules -Config $cfg -Callback $WchStreamCb
}
Write-Output ('__WCH_JSON_START__' + ($res | ConvertTo-Json -Compress))
`, psEscapeSingle(username), removeProfile)

	raw, err := r.execPowerShellStream(ctx, script, nil)
	if err != nil {
		return UserActionResult{}, err
	}
	return parseUserResult(raw)
}

// CreateSnapshot creates a manual full system backup snapshot in backups\.
func (r *Runner) CreateSnapshot(ctx context.Context, reason string, dryRun bool) error {
	done, err := r.tryBeginJob("Buat Backup Snapshot Manual")
	if err != nil {
		return err
	}
	defer done()

	if strings.TrimSpace(reason) == "" {
		reason = "Backup Manual via Web Dashboard"
	}

	script := fmt.Sprintf(`
$res = New-SystemBackupSnapshot -Reason '%s' -IncludeRestorePoint -DryRun:$%t -Callback $WchStreamCb
if (-not $res.Success) { throw "Backup gagal dibuat." }
`, psEscapeSingle(reason), dryRun)

	_, err = r.execPowerShellStream(ctx, script, nil)
	return err
}

// RestoreSnapshot restores exact Registry, Firewall, SSH, Defender, and ExecutionPolicy from a snapshot folder.
func (r *Runner) RestoreSnapshot(ctx context.Context, backupPath string, dryRun bool) error {
	done, err := r.tryBeginJob("Exact Restore Snapshot")
	if err != nil {
		return err
	}
	defer done()

	script := fmt.Sprintf(`
$ok = Invoke-SnapshotRollback -TargetSnapshotPath '%s' -DryRun:$%t -Callback $WchStreamCb
if (-not $ok) { throw "Pemulihan snapshot gagal." }
`, psEscapeSingle(backupPath), dryRun)

	_, err = r.execPowerShellStream(ctx, script, nil)
	return err
}

// FactoryRollback resets all toolkit policies back to Windows defaults.
func (r *Runner) FactoryRollback(ctx context.Context, dryRun bool) error {
	done, err := r.tryBeginJob("Reset Total ke Default Windows")
	if err != nil {
		return err
	}
	defer done()

	script := fmt.Sprintf(`
$ok = Invoke-HardeningRollback -ConfigFilePath $WchConfigPath -DryRun:$%t -Callback $WchStreamCb
if (-not $ok) { throw "Reset total gagal." }
`, dryRun)

	_, err = r.execPowerShellStream(ctx, script, nil)
	return err
}
