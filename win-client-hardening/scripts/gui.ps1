<#
.SYNOPSIS
    Antarmuka Grafis (GUI WinForms) untuk Windows 10/11 Client Security Hardening Toolkit.
.DESCRIPTION
    Menyediakan aplikasi desktop ringan berbasis Windows Forms (.NET Framework bawaan Windows)
    yang kompatibel penuh dengan Windows PowerShell 5.1 tanpa dependensi eksternal.

    Jalankan melalui Run_Security_GUI.bat (otomatis Run as Administrator + mode -STA).
#>

# ==============================================================================
# MUAT ASSEMBLY WINFORMS & MODUL TOOLKIT
# ==============================================================================
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$script:ToolkitRoot = Split-Path -Parent $PSScriptRoot
$script:ConfigPath  = Join-Path $script:ToolkitRoot "config.json"
$script:LogsDir     = Join-Path $script:ToolkitRoot "logs"

if (-not (Test-Path $script:LogsDir)) {
    New-Item -Path $script:LogsDir -ItemType Directory -Force | Out-Null
}

# Muat semua modul engine (dot-source)
. (Join-Path $PSScriptRoot "usb_control.ps1")
. (Join-Path $PSScriptRoot "chrome_policy.ps1")
. (Join-Path $PSScriptRoot "apply_hardening.ps1")
. (Join-Path $PSScriptRoot "rollback.ps1")

# ==============================================================================
# INISIALISASI DATA SISTEM & KONFIGURASI
# ==============================================================================
$script:SysInfo = Get-SystemEnvironmentInfo
$script:Config  = $null

function Load-GuiConfig {
    try {
        $script:Config = Get-HardeningConfig -Path $script:ConfigPath
        return $true
    } catch {
        [System.Windows.Forms.MessageBox]::Show(
            "Gagal membaca file config.json:`r`n$($_.Exception.Message)",
            "Kesalahan Konfigurasi",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
        return $false
    }
}

if (-not (Load-GuiConfig)) {
    exit 1
}

# Peringatan jika bukan Administrator (GUI tetap terbuka agar bisa lihat status / Dry-Run)
if (-not $script:SysInfo.IsAdmin) {
    [System.Windows.Forms.MessageBox]::Show(
        "Aplikasi tidak berjalan sebagai Administrator.`r`nGunakan file 'Run_Security_GUI.bat' agar otomatis Run as Administrator.`r`n`r`nSaat ini Anda hanya dapat melihat status atau menjalankan Mode Simulasi (Dry-Run).",
        "Peringatan Hak Akses",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    ) | Out-Null
}

# ==============================================================================
# WARNA & FONT TEMA
# ==============================================================================
$colorHeaderBg  = [System.Drawing.Color]::FromArgb(30, 41, 59)    # Slate 800
$colorBgMain    = [System.Drawing.Color]::FromArgb(248, 250, 252) # Slate 50
$colorCardBg    = [System.Drawing.Color]::White
$colorPrimary   = [System.Drawing.Color]::FromArgb(15, 118, 110)  # Teal 700
$colorDanger    = [System.Drawing.Color]::FromArgb(185, 28, 28)   # Red 700
$colorWarning   = [System.Drawing.Color]::FromArgb(180, 83, 9)    # Amber 700
$colorSecondary = [System.Drawing.Color]::FromArgb(71, 85, 105)   # Slate 600
$colorLogBg     = [System.Drawing.Color]::FromArgb(15, 23, 42)    # Slate 900

$fontTitle      = New-Object System.Drawing.Font("Segoe UI", 13, [System.Drawing.FontStyle]::Bold)
$fontSubTitle   = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Regular)
$fontBold       = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$fontNormal     = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Regular)
$fontMono       = New-Object System.Drawing.Font("Consolas", 9, [System.Drawing.FontStyle]::Regular)

# ==============================================================================
# FORM UTAMA
# ==============================================================================
$form = New-Object System.Windows.Forms.Form
$form.Text = "Windows 10/11 Client Security Hardening Toolkit v1.0"
$form.Size = New-Object System.Drawing.Size(940, 700)
$form.StartPosition = "CenterScreen"
$form.FormBorderStyle = "FixedSingle"
$form.MaximizeBox = $false
$form.BackColor = $colorBgMain
$form.Font = $fontNormal

# ==============================================================================
# PANEL HEADER ATAS (INFO OS, EDISI PRO/HOME, VIRTUALBOX)
# ==============================================================================
$pnlHeader = New-Object System.Windows.Forms.Panel
$pnlHeader.Location = New-Object System.Drawing.Point(0, 0)
$pnlHeader.Size = New-Object System.Drawing.Size(940, 72)
$pnlHeader.BackColor = $colorHeaderBg
$form.Controls.Add($pnlHeader)

$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text = "Windows 10/11 Client Security Hardening Toolkit"
$lblTitle.Font = $fontTitle
$lblTitle.ForeColor = [System.Drawing.Color]::White
$lblTitle.Location = New-Object System.Drawing.Point(18, 12)
$lblTitle.AutoSize = $true
$pnlHeader.Controls.Add($lblTitle)

$vboxBadge = ""
if ($script:SysInfo.IsVirtualBox) { $vboxBadge = " | [VirtualBox Terdeteksi]" }
$adminBadge = "Standard User"
if ($script:SysInfo.IsAdmin) { $adminBadge = "Administrator" }

$lblSysInfo = New-Object System.Windows.Forms.Label
$lblSysInfo.Text = ("PC: {0}  |  OS: {1} (Build {2})  |  Edisi: {3} ({4})  |  Akses: {5}{6}" -f `
    $script:SysInfo.ComputerName, $script:SysInfo.OsFamily, $script:SysInfo.BuildNumber, `
    $script:SysInfo.EditionID, $script:SysInfo.EditionCategory, $adminBadge, $vboxBadge)
$lblSysInfo.Font = $fontSubTitle
$lblSysInfo.ForeColor = [System.Drawing.Color]::FromArgb(203, 213, 225)
$lblSysInfo.Location = New-Object System.Drawing.Point(20, 42)
$lblSysInfo.AutoSize = $true
$pnlHeader.Controls.Add($lblSysInfo)

# ==============================================================================
# PANEL RINGKASAN STATUS KEAMANAN SAAT INI
# ==============================================================================
$grpStatus = New-Object System.Windows.Forms.GroupBox
$grpStatus.Text = "Status Keamanan Komputer Saat Ini"
$grpStatus.Font = $fontBold
$grpStatus.Location = New-Object System.Drawing.Point(16, 82)
$grpStatus.Size = New-Object System.Drawing.Size(892, 92)
$grpStatus.BackColor = $colorCardBg
$form.Controls.Add($grpStatus)

function New-StatusLabel {
    param([int]$X, [int]$Y, [string]$Title)
    $lblKey = New-Object System.Windows.Forms.Label
    $lblKey.Text = $Title
    $lblKey.Font = $fontNormal
    $lblKey.ForeColor = [System.Drawing.Color]::DimGray
    $lblKey.Location = New-Object System.Drawing.Point($X, $Y)
    $lblKey.Size = New-Object System.Drawing.Size(115, 20)
    $grpStatus.Controls.Add($lblKey)

    $lblVal = New-Object System.Windows.Forms.Label
    $lblVal.Text = "Memuat..."
    $lblVal.Font = $fontBold
    $lblVal.Location = New-Object System.Drawing.Point(($X + 115), $Y)
    $lblVal.Size = New-Object System.Drawing.Size(170, 20)
    $grpStatus.Controls.Add($lblVal)
    return $lblVal
}

$lblStatWsh      = New-StatusLabel -X 14  -Y 26 -Title "Script Host (WSH):"
$lblStatUsb      = New-StatusLabel -X 310 -Y 26 -Title "USB Storage:"
$lblStatChrome   = New-StatusLabel -X 605 -Y 26 -Title "Chrome Policy:"
$lblStatFirewall = New-StatusLabel -X 14  -Y 56 -Title "Windows Firewall:"
$lblStatCfa      = New-StatusLabel -X 310 -Y 56 -Title "Defender CFA:"
$lblStatOperator = New-StatusLabel -X 605 -Y 56 -Title "Akun Operator:"

# ==============================================================================
# TAB CONTROL UTAMA (4 TAB)
# ==============================================================================
$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Location = New-Object System.Drawing.Point(16, 184)
$tabs.Size = New-Object System.Drawing.Size(892, 464)
$tabs.Font = $fontNormal
$form.Controls.Add($tabs)

$tabMain   = New-Object System.Windows.Forms.TabPage("Hardening Utama")
$tabUsbChr = New-Object System.Windows.Forms.TabPage("Kontrol USB & Chrome")
$tabApps   = New-Object System.Windows.Forms.TabPage("Whitelist Aplikasi")
$tabLogs   = New-Object System.Windows.Forms.TabPage("Log Eksekusi")

$tabMain.BackColor   = $colorCardBg
$tabUsbChr.BackColor = $colorCardBg
$tabApps.BackColor   = $colorCardBg
$tabLogs.BackColor   = $colorCardBg

$tabs.TabPages.Add($tabMain)
$tabs.TabPages.Add($tabUsbChr)
$tabs.TabPages.Add($tabApps)
$tabs.TabPages.Add($tabLogs)

# ==============================================================================
# TAB 1: HARDENING UTAMA
# ==============================================================================
$grpModules = New-Object System.Windows.Forms.GroupBox
$grpModules.Text = "Pilih Modul Keamanan yang Akan Diterapkan (Default dari config.json)"
$grpModules.Font = $fontBold
$grpModules.Location = New-Object System.Drawing.Point(14, 14)
$grpModules.Size = New-Object System.Drawing.Size(856, 290)
$tabMain.Controls.Add($grpModules)

function New-ModuleCheckbox {
    param([int]$X, [int]$Y, [string]$Text, [bool]$Checked)
    $cb = New-Object System.Windows.Forms.CheckBox
    $cb.Text = $Text
    $cb.Font = $fontNormal
    $cb.Checked = $Checked
    $cb.Location = New-Object System.Drawing.Point($X, $Y)
    $cb.Size = New-Object System.Drawing.Size(540, 24)
    $grpModules.Controls.Add($cb)
    return $cb
}

$m = $script:Config.modules
$chkOperator   = New-ModuleCheckbox -X 18 -Y 28  -Text "1. Akun Operator (Standard User, dilarang instalasi MSI non-admin)" -Checked ([bool]$m.enable_operator_account_hardening)
$chkUac        = New-ModuleCheckbox -X 18 -Y 58  -Text "2. Hardening UAC (Wajib password Admin di Secure Desktop)" -Checked ([bool]$m.enable_uac_hardening)
$chkRansomware = New-ModuleCheckbox -X 18 -Y 88  -Text "3. Anti-Ransomware & Skrip (Blokir WSH .vbs/.js, SMBv1, AutoRun, LLMNR)" -Checked ([bool]$m.enable_ransomware_script_protection)
$chkOffice     = New-ModuleCheckbox -X 18 -Y 118 -Text "4. Keamanan Macro & Protected View Microsoft Office 2021" -Checked ([bool]$m.enable_office_macro_hardening)
$chkDefender   = New-ModuleCheckbox -X 18 -Y 148 -Text "5. Windows Defender CFA + Whitelist (Accurate, Office 2021, AnyDesk)" -Checked ([bool]$m.enable_defender_cfa)
$chkFirewall   = New-ModuleCheckbox -X 18 -Y 178 -Text "6. Windows Firewall (Blokir SMB 445 Inbound, Izinkan Accurate 3050 & AnyDesk 7070)" -Checked ([bool]$m.enable_firewall_hardening)
$chkUsb        = New-ModuleCheckbox -X 18 -Y 208 -Text "7. Kontrol USB Storage (Flashdisk / HDD Eksternal):" -Checked ([bool]$m.enable_usb_control)
$chkChrome     = New-ModuleCheckbox -X 18 -Y 242 -Text "8. Kebijakan Google Chrome (URL & Ekstensi):" -Checked ([bool]$m.enable_chrome_policy)

$cmbUsbModeMain = New-Object System.Windows.Forms.ComboBox
$cmbUsbModeMain.DropDownStyle = "DropDownList"
$cmbUsbModeMain.Location = New-Object System.Drawing.Point(568, 208)
$cmbUsbModeMain.Size = New-Object System.Drawing.Size(260, 24)
$cmbUsbModeMain.Items.AddRange(@("Disable", "ReadOnly", "Enable"))
$cmbUsbModeMain.SelectedItem = $script:Config.usb_storage.mode
if ($cmbUsbModeMain.SelectedIndex -lt 0) { $cmbUsbModeMain.SelectedIndex = 0 }
$grpModules.Controls.Add($cmbUsbModeMain)

$cmbChromeModeMain = New-Object System.Windows.Forms.ComboBox
$cmbChromeModeMain.DropDownStyle = "DropDownList"
$cmbChromeModeMain.Location = New-Object System.Drawing.Point(568, 242)
$cmbChromeModeMain.Size = New-Object System.Drawing.Size(260, 24)
$cmbChromeModeMain.Items.AddRange(@("blacklist_specific", "whitelist_only"))
$cmbChromeModeMain.SelectedItem = $script:Config.chrome_policy.mode
if ($cmbChromeModeMain.SelectedIndex -lt 0) { $cmbChromeModeMain.SelectedIndex = 0 }
$grpModules.Controls.Add($cmbChromeModeMain)

# Checkbox Mode Simulasi (Dry-Run)
$chkDryRun = New-Object System.Windows.Forms.CheckBox
$chkDryRun.Text = "Mode Simulasi (Dry-Run) - Uji coba aman tanpa mengubah Registry / sistem"
$chkDryRun.Font = $fontBold
$chkDryRun.ForeColor = [System.Drawing.Color]::FromArgb(3, 105, 161)
$chkDryRun.Location = New-Object System.Drawing.Point(18, 314)
$chkDryRun.Size = New-Object System.Drawing.Size(650, 24)
$chkDryRun.Checked = $false
$tabMain.Controls.Add($chkDryRun)

# Tombol Aksi Utama Tab 1
$btnApply = New-Object System.Windows.Forms.Button
$btnApply.Text = "Terapkan Hardening"
$btnApply.Font = $fontBold
$btnApply.BackColor = $colorPrimary
$btnApply.ForeColor = [System.Drawing.Color]::White
$btnApply.FlatStyle = "Flat"
$btnApply.Location = New-Object System.Drawing.Point(18, 352)
$btnApply.Size = New-Object System.Drawing.Size(210, 42)
$tabMain.Controls.Add($btnApply)

$btnRollback = New-Object System.Windows.Forms.Button
$btnRollback.Text = "Kembalikan Default (Rollback)"
$btnRollback.Font = $fontBold
$btnRollback.BackColor = $colorDanger
$btnRollback.ForeColor = [System.Drawing.Color]::White
$btnRollback.FlatStyle = "Flat"
$btnRollback.Location = New-Object System.Drawing.Point(242, 352)
$btnRollback.Size = New-Object System.Drawing.Size(225, 42)
$tabMain.Controls.Add($btnRollback)

$btnRefresh = New-Object System.Windows.Forms.Button
$btnRefresh.Text = "Refresh Status"
$btnRefresh.Font = $fontNormal
$btnRefresh.BackColor = $colorSecondary
$btnRefresh.ForeColor = [System.Drawing.Color]::White
$btnRefresh.FlatStyle = "Flat"
$btnRefresh.Location = New-Object System.Drawing.Point(482, 352)
$btnRefresh.Size = New-Object System.Drawing.Size(170, 42)
$tabMain.Controls.Add($btnRefresh)

$btnOpenLogs = New-Object System.Windows.Forms.Button
$btnOpenLogs.Text = "Buka Folder Logs"
$btnOpenLogs.Font = $fontNormal
$btnOpenLogs.BackColor = $colorSecondary
$btnOpenLogs.ForeColor = [System.Drawing.Color]::White
$btnOpenLogs.FlatStyle = "Flat"
$btnOpenLogs.Location = New-Object System.Drawing.Point(668, 352)
$btnOpenLogs.Size = New-Object System.Drawing.Size(196, 42)
$tabMain.Controls.Add($btnOpenLogs)

$lblNoteMain = New-Object System.Windows.Forms.Label
$lblNoteMain.Text = "Catatan: Backup Registry otomatis dibuat di folder logs\ sebelum penerapan. Keyboard, mouse, printer USB, dan AnyDesk tetap aman."
$lblNoteMain.ForeColor = [System.Drawing.Color]::DimGray
$lblNoteMain.Location = New-Object System.Drawing.Point(18, 404)
$lblNoteMain.Size = New-Object System.Drawing.Size(850, 22)
$tabMain.Controls.Add($lblNoteMain)

# ==============================================================================
# TAB 2: KONTROL CEPAT USB STORAGE & GOOGLE CHROME
# ==============================================================================
$grpUsbQuick = New-Object System.Windows.Forms.GroupBox
$grpUsbQuick.Text = "Aksi Cepat USB Storage (Flashdisk / HDD Eksternal)"
$grpUsbQuick.Font = $fontBold
$grpUsbQuick.Location = New-Object System.Drawing.Point(14, 14)
$grpUsbQuick.Size = New-Object System.Drawing.Size(856, 102)
$tabUsbChr.Controls.Add($grpUsbQuick)

$btnUsbDisable = New-Object System.Windows.Forms.Button
$btnUsbDisable.Text = "Blokir USB (Disable)"
$btnUsbDisable.BackColor = $colorDanger
$btnUsbDisable.ForeColor = [System.Drawing.Color]::White
$btnUsbDisable.FlatStyle = "Flat"
$btnUsbDisable.Location = New-Object System.Drawing.Point(18, 30)
$btnUsbDisable.Size = New-Object System.Drawing.Size(210, 36)
$grpUsbQuick.Controls.Add($btnUsbDisable)

$btnUsbReadOnly = New-Object System.Windows.Forms.Button
$btnUsbReadOnly.Text = "Mode Hanya Baca (ReadOnly)"
$btnUsbReadOnly.BackColor = $colorWarning
$btnUsbReadOnly.ForeColor = [System.Drawing.Color]::White
$btnUsbReadOnly.FlatStyle = "Flat"
$btnUsbReadOnly.Location = New-Object System.Drawing.Point(244, 30)
$btnUsbReadOnly.Size = New-Object System.Drawing.Size(220, 36)
$grpUsbQuick.Controls.Add($btnUsbReadOnly)

$btnUsbEnable = New-Object System.Windows.Forms.Button
$btnUsbEnable.Text = "Aktifkan USB (Enable)"
$btnUsbEnable.BackColor = $colorPrimary
$btnUsbEnable.ForeColor = [System.Drawing.Color]::White
$btnUsbEnable.FlatStyle = "Flat"
$btnUsbEnable.Location = New-Object System.Drawing.Point(480, 30)
$btnUsbEnable.Size = New-Object System.Drawing.Size(210, 36)
$grpUsbQuick.Controls.Add($btnUsbEnable)

$lblUsbNote = New-Object System.Windows.Forms.Label
$lblUsbNote.Text = "Aman: Hanya memengaruhi USB Mass Storage (flashdisk/HDD eksternal). Keyboard, mouse, printer, dan scanner USB tidak terganggu."
$lblUsbNote.Font = $fontNormal
$lblUsbNote.ForeColor = [System.Drawing.Color]::DimGray
$lblUsbNote.Location = New-Object System.Drawing.Point(18, 74)
$lblUsbNote.Size = New-Object System.Drawing.Size(820, 20)
$grpUsbQuick.Controls.Add($lblUsbNote)

# GroupBox Google Chrome Policy Editor
$grpChromeQuick = New-Object System.Windows.Forms.GroupBox
$grpChromeQuick.Text = "Pengaturan Cepat Kebijakan Google Chrome (URL Allowlist & Blocklist)"
$grpChromeQuick.Font = $fontBold
$grpChromeQuick.Location = New-Object System.Drawing.Point(14, 126)
$grpChromeQuick.Size = New-Object System.Drawing.Size(856, 294)
$tabUsbChr.Controls.Add($grpChromeQuick)

$lblAllowUrl = New-Object System.Windows.Forms.Label
$lblAllowUrl.Text = "URL Allowlist (1 domain per baris - Accurate, Office, AnyDesk, dll.):"
$lblAllowUrl.Font = $fontNormal
$lblAllowUrl.Location = New-Object System.Drawing.Point(18, 26)
$lblAllowUrl.Size = New-Object System.Drawing.Size(400, 20)
$grpChromeQuick.Controls.Add($lblAllowUrl)

$txtChromeAllow = New-Object System.Windows.Forms.TextBox
$txtChromeAllow.Multiline = $true
$txtChromeAllow.ScrollBars = "Vertical"
$txtChromeAllow.Font = $fontMono
$txtChromeAllow.Location = New-Object System.Drawing.Point(18, 48)
$txtChromeAllow.Size = New-Object System.Drawing.Size(400, 180)
$grpChromeQuick.Controls.Add($txtChromeAllow)

$lblBlockUrl = New-Object System.Windows.Forms.Label
$lblBlockUrl.Text = "URL Blocklist (dipakai pada mode blacklist_specific):"
$lblBlockUrl.Font = $fontNormal
$lblBlockUrl.Location = New-Object System.Drawing.Point(436, 26)
$lblBlockUrl.Size = New-Object System.Drawing.Size(400, 20)
$grpChromeQuick.Controls.Add($lblBlockUrl)

$txtChromeBlock = New-Object System.Windows.Forms.TextBox
$txtChromeBlock.Multiline = $true
$txtChromeBlock.ScrollBars = "Vertical"
$txtChromeBlock.Font = $fontMono
$txtChromeBlock.Location = New-Object System.Drawing.Point(436, 48)
$txtChromeBlock.Size = New-Object System.Drawing.Size(400, 180)
$grpChromeQuick.Controls.Add($txtChromeBlock)

$btnSaveChrome = New-Object System.Windows.Forms.Button
$btnSaveChrome.Text = "Simpan ke config.json"
$btnSaveChrome.BackColor = $colorSecondary
$btnSaveChrome.ForeColor = [System.Drawing.Color]::White
$btnSaveChrome.FlatStyle = "Flat"
$btnSaveChrome.Location = New-Object System.Drawing.Point(18, 242)
$btnSaveChrome.Size = New-Object System.Drawing.Size(200, 36)
$grpChromeQuick.Controls.Add($btnSaveChrome)

$btnApplyChrome = New-Object System.Windows.Forms.Button
$btnApplyChrome.Text = "Terapkan Kebijakan Chrome"
$btnApplyChrome.BackColor = $colorPrimary
$btnApplyChrome.ForeColor = [System.Drawing.Color]::White
$btnApplyChrome.FlatStyle = "Flat"
$btnApplyChrome.Location = New-Object System.Drawing.Point(234, 242)
$btnApplyChrome.Size = New-Object System.Drawing.Size(220, 36)
$grpChromeQuick.Controls.Add($btnApplyChrome)

$btnRevertChrome = New-Object System.Windows.Forms.Button
$btnRevertChrome.Text = "Hapus Kebijakan Chrome"
$btnRevertChrome.BackColor = $colorDanger
$btnRevertChrome.ForeColor = [System.Drawing.Color]::White
$btnRevertChrome.FlatStyle = "Flat"
$btnRevertChrome.Location = New-Object System.Drawing.Point(470, 242)
$btnRevertChrome.Size = New-Object System.Drawing.Size(210, 36)
$grpChromeQuick.Controls.Add($btnRevertChrome)

# ==============================================================================
# TAB 3: WHITELIST APLIKASI (ACCURATE, OFFICE 2021, ANYDESK)
# ==============================================================================
$lvApps = New-Object System.Windows.Forms.ListView
$lvApps.View = "Details"
$lvApps.FullRowSelect = $true
$lvApps.GridLines = $true
$lvApps.Location = New-Object System.Drawing.Point(14, 16)
$lvApps.Size = New-Object System.Drawing.Size(856, 350)
$lvApps.Columns.Add("Nama Aplikasi", 210) | Out-Null
$lvApps.Columns.Add("Kategori", 110) | Out-Null
$lvApps.Columns.Add("Path Executable", 400) | Out-Null
$lvApps.Columns.Add("Status di PC", 120) | Out-Null
$tabApps.Controls.Add($lvApps)

$btnEditConfig = New-Object System.Windows.Forms.Button
$btnEditConfig.Text = "Buka config.json di Notepad"
$btnEditConfig.BackColor = $colorSecondary
$btnEditConfig.ForeColor = [System.Drawing.Color]::White
$btnEditConfig.FlatStyle = "Flat"
$btnEditConfig.Location = New-Object System.Drawing.Point(14, 380)
$btnEditConfig.Size = New-Object System.Drawing.Size(220, 36)
$tabApps.Controls.Add($btnEditConfig)

$btnReloadConfig = New-Object System.Windows.Forms.Button
$btnReloadConfig.Text = "Muat Ulang config.json"
$btnReloadConfig.BackColor = $colorPrimary
$btnReloadConfig.ForeColor = [System.Drawing.Color]::White
$btnReloadConfig.FlatStyle = "Flat"
$btnReloadConfig.Location = New-Object System.Drawing.Point(250, 380)
$btnReloadConfig.Size = New-Object System.Drawing.Size(200, 36)
$tabApps.Controls.Add($btnReloadConfig)

# ==============================================================================
# TAB 4: LOG EKSEKUSI REAL-TIME
# ==============================================================================
$rtbLog = New-Object System.Windows.Forms.RichTextBox
$rtbLog.ReadOnly = $true
$rtbLog.BackColor = $colorLogBg
$rtbLog.ForeColor = [System.Drawing.Color]::FromArgb(226, 232, 240)
$rtbLog.Font = $fontMono
$rtbLog.Location = New-Object System.Drawing.Point(14, 14)
$rtbLog.Size = New-Object System.Drawing.Size(856, 360)
$tabLogs.Controls.Add($rtbLog)

$btnClearLog = New-Object System.Windows.Forms.Button
$btnClearLog.Text = "Bersihkan Tampilan Log"
$btnClearLog.BackColor = $colorSecondary
$btnClearLog.ForeColor = [System.Drawing.Color]::White
$btnClearLog.FlatStyle = "Flat"
$btnClearLog.Location = New-Object System.Drawing.Point(14, 384)
$btnClearLog.Size = New-Object System.Drawing.Size(200, 36)
$tabLogs.Controls.Add($btnClearLog)

$btnOpenLogFolder2 = New-Object System.Windows.Forms.Button
$btnOpenLogFolder2.Text = "Buka Folder Logs"
$btnOpenLogFolder2.BackColor = $colorPrimary
$btnOpenLogFolder2.ForeColor = [System.Drawing.Color]::White
$btnOpenLogFolder2.FlatStyle = "Flat"
$btnOpenLogFolder2.Location = New-Object System.Drawing.Point(228, 384)
$btnOpenLogFolder2.Size = New-Object System.Drawing.Size(180, 36)
$tabLogs.Controls.Add($btnOpenLogFolder2)

# ==============================================================================
# FUNGSI BANTU UI: APPEND LOG, POPULATE CONFIG, REFRESH STATUS
# ==============================================================================
$script:GuiLogCallback = {
    param($line, $level)
    $color = [System.Drawing.Color]::FromArgb(226, 232, 240)
    switch ($level) {
        "OK"       { $color = [System.Drawing.Color]::FromArgb(74, 222, 128) }
        "WARN"     { $color = [System.Drawing.Color]::FromArgb(250, 204, 21) }
        "ERROR"    { $color = [System.Drawing.Color]::FromArgb(248, 113, 113) }
        "SIMULASI" { $color = [System.Drawing.Color]::FromArgb(56, 189, 248) }
        "SECTION"  { $color = [System.Drawing.Color]::FromArgb(103, 232, 249) }
    }
    $rtbLog.SelectionStart  = $rtbLog.TextLength
    $rtbLog.SelectionLength = 0
    $rtbLog.SelectionColor  = $color
    $rtbLog.AppendText($line + "`r`n")
    $rtbLog.ScrollToCaret()
    [System.Windows.Forms.Application]::DoEvents()
}

function Populate-GuiFromConfig {
    # Sinkronkan checkbox modul & dropdown dari config.json
    $mods = $script:Config.modules
    if ($null -ne $mods) {
        $chkOperator.Checked   = [bool]$mods.enable_operator_account_hardening
        $chkUac.Checked        = [bool]$mods.enable_uac_hardening
        $chkRansomware.Checked = [bool]$mods.enable_ransomware_script_protection
        $chkOffice.Checked     = [bool]$mods.enable_office_macro_hardening
        $chkDefender.Checked   = [bool]$mods.enable_defender_cfa
        $chkFirewall.Checked   = [bool]$mods.enable_firewall_hardening
        $chkUsb.Checked        = [bool]$mods.enable_usb_control
        $chkChrome.Checked     = [bool]$mods.enable_chrome_policy
    }
    if ($null -ne $script:Config.usb_storage.mode) {
        $cmbUsbModeMain.SelectedItem = $script:Config.usb_storage.mode
    }
    if ($null -ne $script:Config.chrome_policy.mode) {
        $cmbChromeModeMain.SelectedItem = $script:Config.chrome_policy.mode
    }

    # Isi daftar URL Chrome
    if ($null -ne $script:Config.chrome_policy.url_allowlist) {
        $txtChromeAllow.Text = ($script:Config.chrome_policy.url_allowlist -join "`r`n")
    }
    if ($null -ne $script:Config.chrome_policy.url_blocklist) {
        $txtChromeBlock.Text = ($script:Config.chrome_policy.url_blocklist -join "`r`n")
    }

    # Isi ListView whitelist aplikasi
    $lvApps.Items.Clear()
    foreach ($app in $script:Config.whitelisted_apps) {
        foreach ($p in $app.paths) {
            $item = New-Object System.Windows.Forms.ListViewItem($app.name)
            $item.SubItems.Add($app.category) | Out-Null
            $item.SubItems.Add($p) | Out-Null
            if (Test-Path $p) {
                $item.SubItems.Add("Ditemukan") | Out-Null
                $item.ForeColor = [System.Drawing.Color]::DarkGreen
            } else {
                $item.SubItems.Add("Belum Terinstal") | Out-Null
                $item.ForeColor = [System.Drawing.Color]::DimGray
            }
            $lvApps.Items.Add($item) | Out-Null
        }
    }
}

function Update-DashboardStatus {
    # 1. WSH
    $wshVal = 1
    $wshKey = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings" -Name "Enabled" -ErrorAction SilentlyContinue
    if ($null -ne $wshKey -and $null -ne $wshKey.Enabled) { $wshVal = [int]$wshKey.Enabled }
    if ($wshVal -eq 0) {
        $lblStatWsh.Text = "Diblokir (Aman)"
        $lblStatWsh.ForeColor = [System.Drawing.Color]::DarkGreen
    } else {
        $lblStatWsh.Text = "Aktif (Default)"
        $lblStatWsh.ForeColor = [System.Drawing.Color]::DarkOrange
    }

    # 2. USB Storage
    $usbSt = Get-UsbStorageStatus
    $lblStatUsb.Text = $usbSt.Mode
    if ($usbSt.Mode -eq "Disable") {
        $lblStatUsb.Text = "Diblokir (Disable)"
        $lblStatUsb.ForeColor = [System.Drawing.Color]::DarkGreen
    } elseif ($usbSt.Mode -eq "ReadOnly") {
        $lblStatUsb.Text = "Hanya Baca (ReadOnly)"
        $lblStatUsb.ForeColor = [System.Drawing.Color]::DarkGoldenrod
    } else {
        $lblStatUsb.Text = "Aktif (Enable)"
        $lblStatUsb.ForeColor = [System.Drawing.Color]::DarkOrange
    }

    # 3. Chrome Policy
    $chrSt = Get-ChromePolicyStatus
    if ($chrSt.IsConfigured) {
        $lblStatChrome.Text = "Aktif ($($chrSt.AllowlistCount) Allow)"
        $lblStatChrome.ForeColor = [System.Drawing.Color]::DarkGreen
    } else {
        $lblStatChrome.Text = "Belum Diatur"
        $lblStatChrome.ForeColor = [System.Drawing.Color]::DarkOrange
    }

    # 4. Windows Firewall
    try {
        $profiles = Get-NetFirewallProfile -ErrorAction Stop
        $disabledCount = @($profiles | Where-Object { $_.Enabled -ne $true }).Count
        if ($disabledCount -eq 0) {
            $lblStatFirewall.Text = "Aktif (Semua Profil)"
            $lblStatFirewall.ForeColor = [System.Drawing.Color]::DarkGreen
        } else {
            $lblStatFirewall.Text = "Sebagian Nonaktif"
            $lblStatFirewall.ForeColor = [System.Drawing.Color]::DarkRed
        }
    } catch {
        $lblStatFirewall.Text = "Tidak Terbaca"
        $lblStatFirewall.ForeColor = [System.Drawing.Color]::DimGray
    }

    # 5. Defender CFA
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        switch ([int]$mp.EnableControlledFolderAccess) {
            1 { $lblStatCfa.Text = "Aktif (Enabled)";    $lblStatCfa.ForeColor = [System.Drawing.Color]::DarkGreen }
            2 { $lblStatCfa.Text = "Audit Mode";         $lblStatCfa.ForeColor = [System.Drawing.Color]::DarkGoldenrod }
            default { $lblStatCfa.Text = "Nonaktif (Default)"; $lblStatCfa.ForeColor = [System.Drawing.Color]::DarkOrange }
        }
    } catch {
        $lblStatCfa.Text = "Tidak Tersedia"
        $lblStatCfa.ForeColor = [System.Drawing.Color]::DimGray
    }

    # 6. Akun Operator
    $opName = $script:Config.operator_account.username
    $u = Get-LocalUser -Name $opName -ErrorAction SilentlyContinue
    if ($null -eq $u) {
        $lblStatOperator.Text = "Belum Ada ($opName)"
        $lblStatOperator.ForeColor = [System.Drawing.Color]::DimGray
    } else {
        $adminGrp = Get-LocalGroupNameBySid -SidString "S-1-5-32-544"
        $members  = Get-LocalGroupMember -Group $adminGrp -ErrorAction SilentlyContinue
        $isAdm = $false
        foreach ($mem in $members) {
            if ($mem.Name -match "(^|\\)$([regex]::Escape($opName))$") { $isAdm = $true }
        }
        if ($isAdm) {
            $lblStatOperator.Text = "PERINGATAN: Admin!"
            $lblStatOperator.ForeColor = [System.Drawing.Color]::DarkRed
        } else {
            $lblStatOperator.Text = "Standard User ($opName)"
            $lblStatOperator.ForeColor = [System.Drawing.Color]::DarkGreen
        }
    }
}

function Set-ButtonsEnabled {
    param([bool]$Enabled)
    $btnApply.Enabled        = $Enabled
    $btnRollback.Enabled     = $Enabled
    $btnRefresh.Enabled      = $Enabled
    $btnUsbDisable.Enabled   = $Enabled
    $btnUsbReadOnly.Enabled  = $Enabled
    $btnUsbEnable.Enabled    = $Enabled
    $btnApplyChrome.Enabled  = $Enabled
    $btnRevertChrome.Enabled = $Enabled
    $btnSaveChrome.Enabled   = $Enabled
    [System.Windows.Forms.Application]::DoEvents()
}

# ==============================================================================
# EVENT HANDLER TOMBOL
# ==============================================================================
$btnRefresh.Add_Click({
    Update-DashboardStatus
    Populate-GuiFromConfig
})

$openLogsAction = {
    if (Test-Path $script:LogsDir) {
        Start-Process explorer.exe $script:LogsDir
    }
}
$btnOpenLogs.Add_Click($openLogsAction)
$btnOpenLogFolder2.Add_Click($openLogsAction)

$btnClearLog.Add_Click({
    $rtbLog.Clear()
})

$btnEditConfig.Add_Click({
    if (Test-Path $script:ConfigPath) {
        Start-Process notepad.exe $script:ConfigPath
    }
})

$btnReloadConfig.Add_Click({
    if (Load-GuiConfig) {
        Populate-GuiFromConfig
        Update-DashboardStatus
        [System.Windows.Forms.MessageBox]::Show("Konfigurasi config.json berhasil dimuat ulang.", "Informasi", "OK", "Information") | Out-Null
    }
})

# Terapkan Hardening Utama
$btnApply.Add_Click({
    $isDry = $chkDryRun.Checked
    $modeMsg = "MENERAPKAN HARDENING ke sistem"
    if ($isDry) { $modeMsg = "menjalankan MODE SIMULASI (Dry-Run)" }

    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Anda akan $modeMsg sesuai pilihan modul.`r`nLanjutkan proses sekarang?",
        "Konfirmasi Hardening",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    # Kumpulkan modul yang tidak dicentang
    $skip = @()
    if (-not $chkOperator.Checked)   { $skip += "operator" }
    if (-not $chkUac.Checked)        { $skip += "uac" }
    if (-not $chkRansomware.Checked) { $skip += "ransomware" }
    if (-not $chkOffice.Checked)     { $skip += "office" }
    if (-not $chkDefender.Checked)   { $skip += "defender" }
    if (-not $chkFirewall.Checked)   { $skip += "firewall" }
    if (-not $chkUsb.Checked)        { $skip += "usb" }
    if (-not $chkChrome.Checked)     { $skip += "chrome" }

    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false

    try {
        $ok = Invoke-HardeningAll `
            -ConfigFilePath $script:ConfigPath `
            -DryRun:$isDry `
            -SkipModules $skip `
            -OverrideUsbMode $cmbUsbModeMain.SelectedItem.ToString() `
            -OverrideChromeMode $cmbChromeModeMain.SelectedItem.ToString() `
            -Callback $script:GuiLogCallback

        Update-DashboardStatus
        if ($ok) {
            [System.Windows.Forms.MessageBox]::Show("Proses selesai! Silakan periksa tab Log Eksekusi untuk detailnya.", "Selesai", "OK", "Information") | Out-Null
        } else {
            [System.Windows.Forms.MessageBox]::Show("Proses dihentikan atau terdapat kesalahan. Periksa tab Log Eksekusi.", "Peringatan", "OK", "Warning") | Out-Null
        }
    } finally {
        Set-ButtonsEnabled $true
    }
})

# Rollback Utama
$btnRollback.Add_Click({
    $isDry = $chkDryRun.Checked
    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Apakah Anda yakin ingin mengembalikan seluruh pengaturan keamanan (USB, Chrome, WSH, UAC, Office, Defender CFA, Firewall) ke default Windows?`r`n`r`nAkun Operator TIDAK akan dihapus otomatis demi keamanan data.",
        "Konfirmasi Safe Rollback",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )
    if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false

    try {
        $ok = Invoke-HardeningRollback `
            -ConfigFilePath $script:ConfigPath `
            -DryRun:$isDry `
            -Callback $script:GuiLogCallback

        Update-DashboardStatus
        if ($ok) {
            [System.Windows.Forms.MessageBox]::Show("Rollback selesai! Disarankan restart komputer agar semua layanan kembali normal.", "Rollback Selesai", "OK", "Information") | Out-Null
        }
    } finally {
        Set-ButtonsEnabled $true
    }
})

# Aksi Cepat USB
$runQuickUsb = {
    param([string]$TargetMode)
    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        $ok = Set-UsbStoragePolicy -Mode $TargetMode -DryRun:$chkDryRun.Checked -LogCallback $script:GuiLogCallback
        Update-DashboardStatus
        if ($ok) {
            $cmbUsbModeMain.SelectedItem = $TargetMode
        }
    } finally {
        Set-ButtonsEnabled $true
    }
}

$btnUsbDisable.Add_Click({  & $runQuickUsb "Disable" })
$btnUsbReadOnly.Add_Click({ & $runQuickUsb "ReadOnly" })
$btnUsbEnable.Add_Click({   & $runQuickUsb "Enable" })

# Simpan daftar URL Chrome ke config.json
$btnSaveChrome.Add_Click({
    try {
        $allowLines = @($txtChromeAllow.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
        $blockLines = @($txtChromeBlock.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })

        $script:Config.chrome_policy.url_allowlist = $allowLines
        $script:Config.chrome_policy.url_blocklist = $blockLines
        $script:Config.chrome_policy.mode          = $cmbChromeModeMain.SelectedItem.ToString()

        $jsonOut = $script:Config | ConvertTo-Json -Depth 10
        [System.IO.File]::WriteAllText($script:ConfigPath, $jsonOut + "`r`n", (New-Object System.Text.UTF8Encoding($false)))

        [System.Windows.Forms.MessageBox]::Show("Daftar URL Chrome berhasil disimpan ke config.json.", "Tersimpan", "OK", "Information") | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Gagal menyimpan config.json: $($_.Exception.Message)", "Error", "OK", "Error") | Out-Null
    }
})

# Terapkan Kebijakan Chrome saja
$btnApplyChrome.Add_Click({
    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        $allowLines = @($txtChromeAllow.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
        $blockLines = @($txtChromeBlock.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
        $script:Config.chrome_policy.url_allowlist = $allowLines
        $script:Config.chrome_policy.url_blocklist = $blockLines
        $script:Config.chrome_policy.mode          = $cmbChromeModeMain.SelectedItem.ToString()

        Set-ChromePolicy -ChromeConfig $script:Config.chrome_policy -DryRun:$chkDryRun.Checked -LogCallback $script:GuiLogCallback | Out-Null
        Update-DashboardStatus
    } finally {
        Set-ButtonsEnabled $true
    }
})

# Hapus Kebijakan Chrome saja
$btnRevertChrome.Add_Click({
    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        Reset-ChromePolicy -DryRun:$chkDryRun.Checked -LogCallback $script:GuiLogCallback | Out-Null
        Update-DashboardStatus
    } finally {
        Set-ButtonsEnabled $true
    }
})

# ==============================================================================
# MUAT DATA AWAL & TAMPILKAN FORM
# ==============================================================================
Populate-GuiFromConfig
Update-DashboardStatus
& $script:GuiLogCallback "Siap digunakan. Silakan pilih modul pada tab 'Hardening Utama' atau gunakan Mode Simulasi (Dry-Run) terlebih dahulu." "INFO"

[void]$form.ShowDialog()
