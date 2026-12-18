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

$guiScriptDir              = $PSScriptRoot
$script:GuiToolkitRoot     = Split-Path -Parent $guiScriptDir
$script:GuiConfigPath      = Join-Path $script:GuiToolkitRoot "config.json"
$script:GuiLocalConfigPath = Join-Path $script:GuiToolkitRoot "config.local.json"
$script:GuiLogsDir         = Join-Path $script:GuiToolkitRoot "logs"

if (-not (Test-Path $script:GuiLogsDir)) {
    New-Item -Path $script:GuiLogsDir -ItemType Directory -Force | Out-Null
}

# Muat semua modul engine (dot-source)
# Catatan: gunakan nama variabel berawalan Gui* agar tidak tertimpa param() modul yang di-dot-source
. (Join-Path $guiScriptDir "usb_control.ps1")
. (Join-Path $guiScriptDir "chrome_policy.ps1")
. (Join-Path $guiScriptDir "ssh_control.ps1")
. (Join-Path $guiScriptDir "apply_hardening.ps1")
. (Join-Path $guiScriptDir "rollback.ps1")

# ==============================================================================
# INISIALISASI DATA SISTEM & KONFIGURASI
# ==============================================================================
$script:SysInfo = Get-SystemEnvironmentInfo
$script:Config  = $null

function Load-GuiConfig {
    try {
        $script:Config = Get-HardeningConfig -Path $script:GuiConfigPath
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
$form.Size = New-Object System.Drawing.Size(940, 760)
$form.StartPosition = "CenterScreen"
$form.FormBorderStyle = "FixedSingle"
$form.MaximizeBox = $false
$form.BackColor = $colorBgMain
$form.Font = $fontNormal

# ==============================================================================
# PANEL HEADER ATAS (INFO OS, EDISI PRO/HOME, VIRTUALBOX, DEVICE ID & HARDWARE)
# ==============================================================================
$pnlHeader = New-Object System.Windows.Forms.Panel
$pnlHeader.Location = New-Object System.Drawing.Point(0, 0)
$pnlHeader.Size = New-Object System.Drawing.Size(940, 92)
$pnlHeader.BackColor = $colorHeaderBg
$form.Controls.Add($pnlHeader)

$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text = "Windows 10/11 Client Security Hardening Toolkit"
$lblTitle.Font = $fontTitle
$lblTitle.ForeColor = [System.Drawing.Color]::White
$lblTitle.Location = New-Object System.Drawing.Point(18, 10)
$lblTitle.AutoSize = $true
$pnlHeader.Controls.Add($lblTitle)

# Badge Kode Unik PC (HWID) & Tombol Salin di pojok kanan atas header
$lblDeviceId = New-Object System.Windows.Forms.Label
$lblDeviceId.Text = "ID: $($script:SysInfo.DeviceId)"
$lblDeviceId.Font = New-Object System.Drawing.Font("Consolas", 10, [System.Drawing.FontStyle]::Bold)
$lblDeviceId.ForeColor = [System.Drawing.Color]::FromArgb(103, 232, 249)
$lblDeviceId.Location = New-Object System.Drawing.Point(642, 13)
$lblDeviceId.Size = New-Object System.Drawing.Size(185, 22)
$lblDeviceId.TextAlign = "MiddleRight"
$pnlHeader.Controls.Add($lblDeviceId)

$btnCopyDeviceId = New-Object System.Windows.Forms.Button
$btnCopyDeviceId.Text = "Salin ID"
$btnCopyDeviceId.Font = New-Object System.Drawing.Font("Segoe UI", 8, [System.Drawing.FontStyle]::Bold)
$btnCopyDeviceId.BackColor = [System.Drawing.Color]::FromArgb(51, 65, 85)
$btnCopyDeviceId.ForeColor = [System.Drawing.Color]::White
$btnCopyDeviceId.FlatStyle = "Flat"
$btnCopyDeviceId.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(100, 116, 139)
$btnCopyDeviceId.Location = New-Object System.Drawing.Point(834, 11)
$btnCopyDeviceId.Size = New-Object System.Drawing.Size(74, 24)
$pnlHeader.Controls.Add($btnCopyDeviceId)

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
$lblSysInfo.Location = New-Object System.Drawing.Point(20, 41)
$lblSysInfo.AutoSize = $true
$pnlHeader.Controls.Add($lblSysInfo)

$lblHwInfo = New-Object System.Windows.Forms.Label
$lblHwInfo.Text = ("HW: {0}  |  RAM: {1}  |  Disk C: {2}  |  IP: {3}  |  MAC: {4}" -f `
    $script:SysInfo.CpuSummary, $script:SysInfo.RamText, $script:SysInfo.DiskCSummary, `
    $script:SysInfo.PrimaryIp, $script:SysInfo.PrimaryMac)
$lblHwInfo.Font = New-Object System.Drawing.Font("Segoe UI", 8.5, [System.Drawing.FontStyle]::Regular)
$lblHwInfo.ForeColor = [System.Drawing.Color]::FromArgb(148, 163, 184)
$lblHwInfo.Location = New-Object System.Drawing.Point(20, 64)
$lblHwInfo.AutoSize = $true
$pnlHeader.Controls.Add($lblHwInfo)

# ==============================================================================
# PANEL RINGKASAN STATUS KEAMANAN SAAT INI
# ==============================================================================
$grpStatus = New-Object System.Windows.Forms.GroupBox
$grpStatus.Text = "Status Keamanan Komputer Saat Ini"
$grpStatus.Font = $fontBold
$grpStatus.Location = New-Object System.Drawing.Point(16, 98)
$grpStatus.Size = New-Object System.Drawing.Size(892, 108)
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

$lblStatWsh      = New-StatusLabel -X 14  -Y 22 -Title "Script Host (WSH):"
$lblStatUsb      = New-StatusLabel -X 310 -Y 22 -Title "USB Storage:"
$lblStatChrome   = New-StatusLabel -X 605 -Y 22 -Title "Chrome Policy:"
$lblStatFirewall = New-StatusLabel -X 14  -Y 49 -Title "Windows Firewall:"
$lblStatCfa      = New-StatusLabel -X 310 -Y 49 -Title "Defender CFA:"
$lblStatOperator = New-StatusLabel -X 605 -Y 49 -Title "Akun Kantor:"
$lblStatSsh      = New-StatusLabel -X 14  -Y 76 -Title "OpenSSH Server:"
$lblStatSsh.Size = New-Object System.Drawing.Size(170, 20)
$lblStatConfig      = New-StatusLabel -X 310 -Y 76 -Title "Mode Config:"
$lblStatConfig.Size = New-Object System.Drawing.Size(280, 20)

# ==============================================================================
# TAB CONTROL UTAMA (5 TAB)
# ==============================================================================
$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Location = New-Object System.Drawing.Point(16, 212)
$tabs.Size = New-Object System.Drawing.Size(892, 496)
$tabs.Font = $fontNormal
$form.Controls.Add($tabs)

$tabMain   = New-Object System.Windows.Forms.TabPage("Hardening Utama")
$tabUsbChr = New-Object System.Windows.Forms.TabPage("Kontrol USB & Chrome")
$tabNet    = New-Object System.Windows.Forms.TabPage("Firewall & OpenSSH")
$tabApps   = New-Object System.Windows.Forms.TabPage("Whitelist Aplikasi")
$tabLogs   = New-Object System.Windows.Forms.TabPage("Log Eksekusi")

$tabMain.BackColor   = $colorCardBg
$tabUsbChr.BackColor = $colorCardBg
$tabNet.BackColor    = $colorCardBg
$tabApps.BackColor   = $colorCardBg
$tabLogs.BackColor   = $colorCardBg

$tabs.TabPages.Add($tabMain)
$tabs.TabPages.Add($tabUsbChr)
$tabs.TabPages.Add($tabNet)
$tabs.TabPages.Add($tabApps)
$tabs.TabPages.Add($tabLogs)

# ==============================================================================
# TAB 1: HARDENING UTAMA
# ==============================================================================
$grpModules = New-Object System.Windows.Forms.GroupBox
$grpModules.Text = "Pilih Modul Keamanan yang Akan Diterapkan (Default dari config.json)"
$grpModules.Font = $fontBold
$grpModules.Location = New-Object System.Drawing.Point(14, 14)
$grpModules.Size = New-Object System.Drawing.Size(856, 318)
$tabMain.Controls.Add($grpModules)

function New-ModuleCheckbox {
    param([int]$X, [int]$Y, [string]$Text, [bool]$Checked)
    $cb = New-Object System.Windows.Forms.CheckBox
    $cb.Text = $Text
    $cb.UseMnemonic = $false
    $cb.Font = $fontNormal
    $cb.Checked = $Checked
    $cb.Location = New-Object System.Drawing.Point($X, $Y)
    $cb.Size = New-Object System.Drawing.Size(540, 24)
    $grpModules.Controls.Add($cb)
    return $cb
}

$m = $script:Config.modules
$chkOperator   = New-ModuleCheckbox -X 18 -Y 28  -Text "1. Akun Kantor (ITAdmin & Operator + Blokir MSI, CMD & Regedit untuk Operator)" -Checked ([bool]$m.enable_operator_account_hardening)
$chkOperator.Size = New-Object System.Drawing.Size(760, 24)
$chkUac        = New-ModuleCheckbox -X 18 -Y 58  -Text "2. Hardening UAC (Wajib password Admin di Secure Desktop)" -Checked ([bool]$m.enable_uac_hardening)
$chkRansomware = New-ModuleCheckbox -X 18 -Y 88  -Text "3. Anti-Ransomware, Blokir .exe Downloads/AppData (SRP), Auto Screen Lock & Kunci ACL" -Checked ([bool]$m.enable_ransomware_script_protection)
$chkRansomware.Size = New-Object System.Drawing.Size(780, 24)
$chkOffice     = New-ModuleCheckbox -X 18 -Y 118 -Text "4. Keamanan Macro & Protected View Microsoft Office 2021" -Checked ([bool]$m.enable_office_macro_hardening)
$chkDefender   = New-ModuleCheckbox -X 18 -Y 148 -Text "5. Windows Defender CFA + Whitelist (Accurate, Office 2021, AnyDesk)" -Checked ([bool]$m.enable_defender_cfa)
$chkFirewall   = New-ModuleCheckbox -X 18 -Y 178 -Text "6. Windows Firewall (Blokir SMB 445 Inbound, Izinkan Accurate 3050 & AnyDesk 7070)" -Checked ([bool]$m.enable_firewall_hardening)
$chkUsb        = New-ModuleCheckbox -X 18 -Y 208 -Text "7. Kontrol USB Storage & Transfer File HP/MTP (Mouse/Keyboard Aman):" -Checked ([bool]$m.enable_usb_control)
$chkChrome     = New-ModuleCheckbox -X 18 -Y 242 -Text "8. Kebijakan Browser Google Chrome & Microsoft Edge (URL & Ekstensi):" -Checked ([bool]$m.enable_chrome_policy)
$chkSsh        = New-ModuleCheckbox -X 18 -Y 276 -Text "9. OpenSSH Server (Remote Admin IT via SSH - Hanya ITAdmin & Firewall Terbatas)" -Checked ([bool]$m.enable_openssh_server)
$chkSsh.Size   = New-Object System.Drawing.Size(780, 24)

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
$chkDryRun.UseMnemonic = $false
$chkDryRun.Font = $fontBold
$chkDryRun.ForeColor = [System.Drawing.Color]::FromArgb(3, 105, 161)
$chkDryRun.Location = New-Object System.Drawing.Point(18, 342)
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
$btnApply.Location = New-Object System.Drawing.Point(18, 376)
$btnApply.Size = New-Object System.Drawing.Size(210, 42)
$tabMain.Controls.Add($btnApply)

$btnRollback = New-Object System.Windows.Forms.Button
$btnRollback.Text = "Kembalikan Default (Rollback)"
$btnRollback.Font = $fontBold
$btnRollback.BackColor = $colorDanger
$btnRollback.ForeColor = [System.Drawing.Color]::White
$btnRollback.FlatStyle = "Flat"
$btnRollback.Location = New-Object System.Drawing.Point(242, 376)
$btnRollback.Size = New-Object System.Drawing.Size(225, 42)
$tabMain.Controls.Add($btnRollback)

$btnRefresh = New-Object System.Windows.Forms.Button
$btnRefresh.Text = "Refresh Status"
$btnRefresh.Font = $fontNormal
$btnRefresh.BackColor = $colorSecondary
$btnRefresh.ForeColor = [System.Drawing.Color]::White
$btnRefresh.FlatStyle = "Flat"
$btnRefresh.Location = New-Object System.Drawing.Point(482, 376)
$btnRefresh.Size = New-Object System.Drawing.Size(170, 42)
$tabMain.Controls.Add($btnRefresh)

$btnOpenLogs = New-Object System.Windows.Forms.Button
$btnOpenLogs.Text = "Buka Folder Logs"
$btnOpenLogs.Font = $fontNormal
$btnOpenLogs.BackColor = $colorSecondary
$btnOpenLogs.ForeColor = [System.Drawing.Color]::White
$btnOpenLogs.FlatStyle = "Flat"
$btnOpenLogs.Location = New-Object System.Drawing.Point(668, 376)
$btnOpenLogs.Size = New-Object System.Drawing.Size(196, 42)
$tabMain.Controls.Add($btnOpenLogs)

$lblNoteMain = New-Object System.Windows.Forms.Label
$lblNoteMain.Text = "Catatan: Backup Registry otomatis dibuat di folder logs\ sebelum penerapan. Keyboard, mouse, printer USB, dan AnyDesk tetap aman."
$lblNoteMain.ForeColor = [System.Drawing.Color]::DimGray
$lblNoteMain.Location = New-Object System.Drawing.Point(18, 428)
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
$btnSaveChrome.Text = "Simpan ke config.local.json"
$btnSaveChrome.BackColor = $colorSecondary
$btnSaveChrome.ForeColor = [System.Drawing.Color]::White
$btnSaveChrome.FlatStyle = "Flat"
$btnSaveChrome.Location = New-Object System.Drawing.Point(18, 242)
$btnSaveChrome.Size = New-Object System.Drawing.Size(210, 36)
$grpChromeQuick.Controls.Add($btnSaveChrome)

$btnApplyChrome = New-Object System.Windows.Forms.Button
$btnApplyChrome.Text = "Terapkan Kebijakan Chrome"
$btnApplyChrome.BackColor = $colorPrimary
$btnApplyChrome.ForeColor = [System.Drawing.Color]::White
$btnApplyChrome.FlatStyle = "Flat"
$btnApplyChrome.Location = New-Object System.Drawing.Point(242, 242)
$btnApplyChrome.Size = New-Object System.Drawing.Size(215, 36)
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
# TAB 3: FIREWALL CUSTOM IP/PORT WHITELIST & OPENSSH (DUAL JSON READ-WRITE)
# ==============================================================================
$grpCustomFw = New-Object System.Windows.Forms.GroupBox
$grpCustomFw.Text = "Custom IP & Port Whitelist Firewall (Disimpan ke config.local.json)"
$grpCustomFw.Font = $fontBold
$grpCustomFw.Location = New-Object System.Drawing.Point(14, 10)
$grpCustomFw.Size = New-Object System.Drawing.Size(856, 230)
$tabNet.Controls.Add($grpCustomFw)

$lvFwRules = New-Object System.Windows.Forms.ListView
$lvFwRules.View = "Details"
$lvFwRules.FullRowSelect = $true
$lvFwRules.GridLines = $true
$lvFwRules.Font = $fontNormal
$lvFwRules.Location = New-Object System.Drawing.Point(12, 22)
$lvFwRules.Size = New-Object System.Drawing.Size(832, 122)
$lvFwRules.Columns.Add("Nama Aturan", 215) | Out-Null
$lvFwRules.Columns.Add("Arah", 85) | Out-Null
$lvFwRules.Columns.Add("Protokol", 70) | Out-Null
$lvFwRules.Columns.Add("Port", 100) | Out-Null
$lvFwRules.Columns.Add("IP / Subnet", 230) | Out-Null
$lvFwRules.Columns.Add("Aksi", 70) | Out-Null
$grpCustomFw.Controls.Add($lvFwRules)

function New-SmallLabel {
    param($Parent, [int]$X, [int]$Y, [int]$W, [string]$Text)
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $Text
    $l.UseMnemonic = $false
    $l.Font = $fontNormal
    $l.ForeColor = [System.Drawing.Color]::DimGray
    $l.Location = New-Object System.Drawing.Point($X, $Y)
    $l.Size = New-Object System.Drawing.Size($W, 16)
    $Parent.Controls.Add($l)
    return $l
}

New-SmallLabel $grpCustomFw 12  150 165 "Nama Aturan:" | Out-Null
New-SmallLabel $grpCustomFw 184 150 84  "Arah:" | Out-Null
New-SmallLabel $grpCustomFw 274 150 68  "Protokol:" | Out-Null
New-SmallLabel $grpCustomFw 348 150 92  "Port:" | Out-Null
New-SmallLabel $grpCustomFw 446 150 162 "IP / Subnet:" | Out-Null
New-SmallLabel $grpCustomFw 614 150 68  "Aksi:" | Out-Null

$txtFwName = New-Object System.Windows.Forms.TextBox
$txtFwName.Font = $fontNormal
$txtFwName.Location = New-Object System.Drawing.Point(12, 168)
$txtFwName.Size = New-Object System.Drawing.Size(166, 24)
$grpCustomFw.Controls.Add($txtFwName)

$cmbFwDir = New-Object System.Windows.Forms.ComboBox
$cmbFwDir.DropDownStyle = "DropDownList"
$cmbFwDir.Font = $fontNormal
$cmbFwDir.Location = New-Object System.Drawing.Point(184, 168)
$cmbFwDir.Size = New-Object System.Drawing.Size(84, 24)
$cmbFwDir.Items.AddRange(@("Outbound", "Inbound"))
$cmbFwDir.SelectedIndex = 0
$grpCustomFw.Controls.Add($cmbFwDir)

$cmbFwProto = New-Object System.Windows.Forms.ComboBox
$cmbFwProto.DropDownStyle = "DropDownList"
$cmbFwProto.Font = $fontNormal
$cmbFwProto.Location = New-Object System.Drawing.Point(274, 168)
$cmbFwProto.Size = New-Object System.Drawing.Size(68, 24)
$cmbFwProto.Items.AddRange(@("TCP", "UDP", "Any"))
$cmbFwProto.SelectedIndex = 0
$grpCustomFw.Controls.Add($cmbFwProto)

$txtFwPort = New-Object System.Windows.Forms.TextBox
$txtFwPort.Font = $fontNormal
$txtFwPort.Text = "445"
$txtFwPort.Location = New-Object System.Drawing.Point(348, 168)
$txtFwPort.Size = New-Object System.Drawing.Size(92, 24)
$grpCustomFw.Controls.Add($txtFwPort)

$txtFwIp = New-Object System.Windows.Forms.TextBox
$txtFwIp.Font = $fontNormal
$txtFwIp.Text = "LocalSubnet"
$txtFwIp.Location = New-Object System.Drawing.Point(446, 168)
$txtFwIp.Size = New-Object System.Drawing.Size(162, 24)
$grpCustomFw.Controls.Add($txtFwIp)

$cmbFwAction = New-Object System.Windows.Forms.ComboBox
$cmbFwAction.DropDownStyle = "DropDownList"
$cmbFwAction.Font = $fontNormal
$cmbFwAction.Location = New-Object System.Drawing.Point(614, 168)
$cmbFwAction.Size = New-Object System.Drawing.Size(68, 24)
$cmbFwAction.Items.AddRange(@("Allow", "Block"))
$cmbFwAction.SelectedIndex = 0
$grpCustomFw.Controls.Add($cmbFwAction)

$btnAddFwRule = New-Object System.Windows.Forms.Button
$btnAddFwRule.Text = "+ Tambah"
$btnAddFwRule.Font = $fontNormal
$btnAddFwRule.BackColor = $colorPrimary
$btnAddFwRule.ForeColor = [System.Drawing.Color]::White
$btnAddFwRule.FlatStyle = "Flat"
$btnAddFwRule.Location = New-Object System.Drawing.Point(688, 166)
$btnAddFwRule.Size = New-Object System.Drawing.Size(78, 26)
$grpCustomFw.Controls.Add($btnAddFwRule)

$btnDelFwRule = New-Object System.Windows.Forms.Button
$btnDelFwRule.Text = "Hapus"
$btnDelFwRule.Font = $fontNormal
$btnDelFwRule.BackColor = $colorDanger
$btnDelFwRule.ForeColor = [System.Drawing.Color]::White
$btnDelFwRule.FlatStyle = "Flat"
$btnDelFwRule.Location = New-Object System.Drawing.Point(772, 166)
$btnDelFwRule.Size = New-Object System.Drawing.Size(72, 26)
$grpCustomFw.Controls.Add($btnDelFwRule)

$lblFwHint = New-Object System.Windows.Forms.Label
$lblFwHint.Text = "Tips: Isi 1 IP (192.168.1.10), subnet (192.168.1.0/24), daftar koma, LocalSubnet, atau Any. Port boleh koma (80,443) atau Any."
$lblFwHint.Font = $fontNormal
$lblFwHint.ForeColor = [System.Drawing.Color]::DimGray
$lblFwHint.Location = New-Object System.Drawing.Point(12, 200)
$lblFwHint.Size = New-Object System.Drawing.Size(830, 20)
$grpCustomFw.Controls.Add($lblFwHint)

# GroupBox OpenSSH Editor
$grpSshEditor = New-Object System.Windows.Forms.GroupBox
$grpSshEditor.Text = "Pengaturan OpenSSH Server (Remote Admin IT)"
$grpSshEditor.Font = $fontBold
$grpSshEditor.Location = New-Object System.Drawing.Point(14, 246)
$grpSshEditor.Size = New-Object System.Drawing.Size(856, 174)
$tabNet.Controls.Add($grpSshEditor)

New-SmallLabel $grpSshEditor 14  22 70  "Port SSH:" | Out-Null
$txtSshPort = New-Object System.Windows.Forms.TextBox
$txtSshPort.Font = $fontNormal
$txtSshPort.Location = New-Object System.Drawing.Point(14, 40)
$txtSshPort.Size = New-Object System.Drawing.Size(80, 24)
$grpSshEditor.Controls.Add($txtSshPort)

New-SmallLabel $grpSshEditor 108 22 280 "Allowed Users (pisah koma, misal ITAdmin):" | Out-Null
$txtSshUsers = New-Object System.Windows.Forms.TextBox
$txtSshUsers.Font = $fontNormal
$txtSshUsers.Location = New-Object System.Drawing.Point(108, 40)
$txtSshUsers.Size = New-Object System.Drawing.Size(282, 24)
$grpSshEditor.Controls.Add($txtSshUsers)

New-SmallLabel $grpSshEditor 14  72 376 "Allowed IP / Subnet Firewall SSH (pisah koma, misal LocalSubnet / 192.168.1.10):" | Out-Null
$txtSshSources = New-Object System.Windows.Forms.TextBox
$txtSshSources.Font = $fontNormal
$txtSshSources.Location = New-Object System.Drawing.Point(14, 90)
$txtSshSources.Size = New-Object System.Drawing.Size(376, 24)
$grpSshEditor.Controls.Add($txtSshSources)

$chkSshPwAuth = New-Object System.Windows.Forms.CheckBox
$chkSshPwAuth.Text = "Izinkan Login Password (matikan jika sudah pakai SSH Key)"
$chkSshPwAuth.UseMnemonic = $false
$chkSshPwAuth.Font = $fontNormal
$chkSshPwAuth.Location = New-Object System.Drawing.Point(14, 122)
$chkSshPwAuth.Size = New-Object System.Drawing.Size(380, 22)
$grpSshEditor.Controls.Add($chkSshPwAuth)

$lblSshHint = New-Object System.Windows.Forms.Label
$lblSshHint.Text = "Akun Operator otomatis diblokir jika tidak masuk Allowed Users."
$lblSshHint.Font = $fontNormal
$lblSshHint.ForeColor = [System.Drawing.Color]::DimGray
$lblSshHint.Location = New-Object System.Drawing.Point(14, 146)
$lblSshHint.Size = New-Object System.Drawing.Size(380, 20)
$grpSshEditor.Controls.Add($lblSshHint)

New-SmallLabel $grpSshEditor 410 22 430 "SSH Public Keys (1 key per baris, opsional untuk login tanpa password):" | Out-Null
$txtSshKeys = New-Object System.Windows.Forms.TextBox
$txtSshKeys.Multiline = $true
$txtSshKeys.ScrollBars = "Vertical"
$txtSshKeys.Font = $fontMono
$txtSshKeys.Location = New-Object System.Drawing.Point(410, 40)
$txtSshKeys.Size = New-Object System.Drawing.Size(432, 120)
$grpSshEditor.Controls.Add($txtSshKeys)

$btnSaveNetLocal = New-Object System.Windows.Forms.Button
$btnSaveNetLocal.Text = "Simpan ke config.local.json"
$btnSaveNetLocal.Font = $fontNormal
$btnSaveNetLocal.BackColor = $colorSecondary
$btnSaveNetLocal.ForeColor = [System.Drawing.Color]::White
$btnSaveNetLocal.FlatStyle = "Flat"
$btnSaveNetLocal.Location = New-Object System.Drawing.Point(14, 424)
$btnSaveNetLocal.Size = New-Object System.Drawing.Size(215, 36)
$tabNet.Controls.Add($btnSaveNetLocal)

$btnApplyFwSsh = New-Object System.Windows.Forms.Button
$btnApplyFwSsh.Text = "Terapkan Firewall & SSH"
$btnApplyFwSsh.Font = $fontBold
$btnApplyFwSsh.BackColor = $colorPrimary
$btnApplyFwSsh.ForeColor = [System.Drawing.Color]::White
$btnApplyFwSsh.FlatStyle = "Flat"
$btnApplyFwSsh.Location = New-Object System.Drawing.Point(242, 424)
$btnApplyFwSsh.Size = New-Object System.Drawing.Size(220, 36)
$tabNet.Controls.Add($btnApplyFwSsh)

$btnDisableSsh = New-Object System.Windows.Forms.Button
$btnDisableSsh.Text = "Nonaktifkan OpenSSH"
$btnDisableSsh.Font = $fontNormal
$btnDisableSsh.BackColor = $colorDanger
$btnDisableSsh.ForeColor = [System.Drawing.Color]::White
$btnDisableSsh.FlatStyle = "Flat"
$btnDisableSsh.Location = New-Object System.Drawing.Point(476, 424)
$btnDisableSsh.Size = New-Object System.Drawing.Size(185, 36)
$tabNet.Controls.Add($btnDisableSsh)

# ==============================================================================
# TAB 4: WHITELIST APLIKASI (ACCURATE, OFFICE 2021, ANYDESK + EDITOR GUI)
# ==============================================================================
$lvApps = New-Object System.Windows.Forms.ListView
$lvApps.View = "Details"
$lvApps.FullRowSelect = $true
$lvApps.GridLines = $true
$lvApps.Location = New-Object System.Drawing.Point(14, 12)
$lvApps.Size = New-Object System.Drawing.Size(856, 250)
$lvApps.Columns.Add("Nama Aplikasi", 205) | Out-Null
$lvApps.Columns.Add("Kategori", 105) | Out-Null
$lvApps.Columns.Add("Path Executable (.exe)", 400) | Out-Null
$lvApps.Columns.Add("Status di PC", 115) | Out-Null
$tabApps.Controls.Add($lvApps)

$grpAddApp = New-Object System.Windows.Forms.GroupBox
$grpAddApp.Text = "Tambah / Kelola Whitelist Aplikasi Tanpa Edit JSON Manual"
$grpAddApp.Font = $fontBold
$grpAddApp.Location = New-Object System.Drawing.Point(14, 270)
$grpAddApp.Size = New-Object System.Drawing.Size(856, 136)
$tabApps.Controls.Add($grpAddApp)

New-SmallLabel $grpAddApp 12  22 200 "Nama Aplikasi:" | Out-Null
New-SmallLabel $grpAddApp 222 22 125 "Kategori:" | Out-Null
New-SmallLabel $grpAddApp 356 22 385 "Path File Executable (.exe):" | Out-Null

$txtAppName = New-Object System.Windows.Forms.TextBox
$txtAppName.Font = $fontNormal
$txtAppName.Location = New-Object System.Drawing.Point(12, 40)
$txtAppName.Size = New-Object System.Drawing.Size(202, 24)
$grpAddApp.Controls.Add($txtAppName)

$cmbAppCat = New-Object System.Windows.Forms.ComboBox
$cmbAppCat.DropDownStyle = "DropDown"
$cmbAppCat.Font = $fontNormal
$cmbAppCat.Location = New-Object System.Drawing.Point(222, 40)
$cmbAppCat.Size = New-Object System.Drawing.Size(126, 24)
$cmbAppCat.Items.AddRange(@("Accounting", "Productivity", "RemoteSupport", "InternalApp", "Utility", "Other"))
$cmbAppCat.SelectedIndex = 3
$grpAddApp.Controls.Add($cmbAppCat)

$txtAppPath = New-Object System.Windows.Forms.TextBox
$txtAppPath.Font = $fontNormal
$txtAppPath.Location = New-Object System.Drawing.Point(356, 40)
$txtAppPath.Size = New-Object System.Drawing.Size(386, 24)
$grpAddApp.Controls.Add($txtAppPath)

$btnBrowseApp = New-Object System.Windows.Forms.Button
$btnBrowseApp.Text = "Browse .exe"
$btnBrowseApp.Font = $fontNormal
$btnBrowseApp.BackColor = $colorSecondary
$btnBrowseApp.ForeColor = [System.Drawing.Color]::White
$btnBrowseApp.FlatStyle = "Flat"
$btnBrowseApp.Location = New-Object System.Drawing.Point(748, 39)
$btnBrowseApp.Size = New-Object System.Drawing.Size(96, 26)
$grpAddApp.Controls.Add($btnBrowseApp)

$chkAppCfa = New-Object System.Windows.Forms.CheckBox
$chkAppCfa.Text = "Izinkan di Defender CFA"
$chkAppCfa.UseMnemonic = $false
$chkAppCfa.Font = $fontNormal
$chkAppCfa.Checked = $true
$chkAppCfa.Location = New-Object System.Drawing.Point(12, 78)
$chkAppCfa.Size = New-Object System.Drawing.Size(175, 22)
$grpAddApp.Controls.Add($chkAppCfa)

$chkAppFw = New-Object System.Windows.Forms.CheckBox
$chkAppFw.Text = "Izinkan di Windows Firewall"
$chkAppFw.UseMnemonic = $false
$chkAppFw.Font = $fontNormal
$chkAppFw.Checked = $true
$chkAppFw.Location = New-Object System.Drawing.Point(195, 78)
$chkAppFw.Size = New-Object System.Drawing.Size(195, 22)
$grpAddApp.Controls.Add($chkAppFw)

$btnAddApp = New-Object System.Windows.Forms.Button
$btnAddApp.Text = "+ Tambah ke Daftar"
$btnAddApp.Font = $fontBold
$btnAddApp.BackColor = $colorPrimary
$btnAddApp.ForeColor = [System.Drawing.Color]::White
$btnAddApp.FlatStyle = "Flat"
$btnAddApp.Location = New-Object System.Drawing.Point(536, 74)
$btnAddApp.Size = New-Object System.Drawing.Size(156, 30)
$grpAddApp.Controls.Add($btnAddApp)

$btnDelApp = New-Object System.Windows.Forms.Button
$btnDelApp.Text = "Hapus Terpilih"
$btnDelApp.Font = $fontNormal
$btnDelApp.BackColor = $colorDanger
$btnDelApp.ForeColor = [System.Drawing.Color]::White
$btnDelApp.FlatStyle = "Flat"
$btnDelApp.Location = New-Object System.Drawing.Point(700, 74)
$btnDelApp.Size = New-Object System.Drawing.Size(144, 30)
$grpAddApp.Controls.Add($btnDelApp)

$lblAppHint = New-Object System.Windows.Forms.Label
$lblAppHint.Text = "Klik 'Browse .exe' untuk memilih aplikasi langsung dari PC, lalu klik '+ Tambah ke Daftar' dan 'Simpan ke config.local.json'."
$lblAppHint.Font = $fontNormal
$lblAppHint.ForeColor = [System.Drawing.Color]::DimGray
$lblAppHint.Location = New-Object System.Drawing.Point(12, 108)
$lblAppHint.Size = New-Object System.Drawing.Size(830, 20)
$grpAddApp.Controls.Add($lblAppHint)

$btnSaveAppsLocal = New-Object System.Windows.Forms.Button
$btnSaveAppsLocal.Text = "Simpan ke config.local.json"
$btnSaveAppsLocal.Font = $fontBold
$btnSaveAppsLocal.BackColor = $colorPrimary
$btnSaveAppsLocal.ForeColor = [System.Drawing.Color]::White
$btnSaveAppsLocal.FlatStyle = "Flat"
$btnSaveAppsLocal.Location = New-Object System.Drawing.Point(14, 418)
$btnSaveAppsLocal.Size = New-Object System.Drawing.Size(215, 36)
$tabApps.Controls.Add($btnSaveAppsLocal)

$btnEditLocalConfig = New-Object System.Windows.Forms.Button
$btnEditLocalConfig.Text = "Buka config.local.json"
$btnEditLocalConfig.BackColor = $colorSecondary
$btnEditLocalConfig.ForeColor = [System.Drawing.Color]::White
$btnEditLocalConfig.FlatStyle = "Flat"
$btnEditLocalConfig.Location = New-Object System.Drawing.Point(242, 418)
$btnEditLocalConfig.Size = New-Object System.Drawing.Size(185, 36)
$tabApps.Controls.Add($btnEditLocalConfig)

$btnEditConfig = New-Object System.Windows.Forms.Button
$btnEditConfig.Text = "Buka config.json (Default)"
$btnEditConfig.BackColor = $colorSecondary
$btnEditConfig.ForeColor = [System.Drawing.Color]::White
$btnEditConfig.FlatStyle = "Flat"
$btnEditConfig.Location = New-Object System.Drawing.Point(438, 418)
$btnEditConfig.Size = New-Object System.Drawing.Size(195, 36)
$tabApps.Controls.Add($btnEditConfig)

$btnReloadConfig = New-Object System.Windows.Forms.Button
$btnReloadConfig.Text = "Muat Ulang Konfigurasi"
$btnReloadConfig.BackColor = $colorSecondary
$btnReloadConfig.ForeColor = [System.Drawing.Color]::White
$btnReloadConfig.FlatStyle = "Flat"
$btnReloadConfig.Location = New-Object System.Drawing.Point(644, 418)
$btnReloadConfig.Size = New-Object System.Drawing.Size(190, 36)
$tabApps.Controls.Add($btnReloadConfig)

# ==============================================================================
# TAB 5: LOG EKSEKUSI REAL-TIME (FIXED-WIDTH / MONOSPACE RATA KOLOM)
# ==============================================================================
$rtbLog = New-Object System.Windows.Forms.RichTextBox
$rtbLog.ReadOnly = $true
$rtbLog.WordWrap = $false
$rtbLog.ScrollBars = "Both"
$rtbLog.BackColor = $colorLogBg
$rtbLog.ForeColor = [System.Drawing.Color]::FromArgb(226, 232, 240)
$rtbLog.Font = $fontMono
$rtbLog.Location = New-Object System.Drawing.Point(14, 12)
$rtbLog.Size = New-Object System.Drawing.Size(856, 396)
$tabLogs.Controls.Add($rtbLog)

$btnClearLog = New-Object System.Windows.Forms.Button
$btnClearLog.Text = "Bersihkan Tampilan Log"
$btnClearLog.BackColor = $colorSecondary
$btnClearLog.ForeColor = [System.Drawing.Color]::White
$btnClearLog.FlatStyle = "Flat"
$btnClearLog.Location = New-Object System.Drawing.Point(14, 418)
$btnClearLog.Size = New-Object System.Drawing.Size(200, 36)
$tabLogs.Controls.Add($btnClearLog)

$btnOpenLogFolder2 = New-Object System.Windows.Forms.Button
$btnOpenLogFolder2.Text = "Buka Folder Logs"
$btnOpenLogFolder2.BackColor = $colorPrimary
$btnOpenLogFolder2.ForeColor = [System.Drawing.Color]::White
$btnOpenLogFolder2.FlatStyle = "Flat"
$btnOpenLogFolder2.Location = New-Object System.Drawing.Point(228, 418)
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
    $displayLine = [string]$line
    if ($displayLine -notmatch "^\[\d{4}-\d{2}-\d{2}\s\d{2}:\d{2}:\d{2}\]") {
        $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        $lvlPad = ([string]$level).PadRight(8)
        $displayLine = "[$ts] [$lvlPad] $displayLine"
    }
    $rtbLog.SelectionStart  = $rtbLog.TextLength
    $rtbLog.SelectionLength = 0
    $rtbLog.SelectionColor  = $color
    $rtbLog.AppendText($displayLine + "`r`n")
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
        $chkSsh.Checked        = [bool]$mods.enable_openssh_server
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

    # Isi ListView Custom Firewall Rules
    $lvFwRules.Items.Clear()
    if ($null -ne $script:Config.firewall -and $null -ne $script:Config.firewall.custom_rules) {
        foreach ($cr in @($script:Config.firewall.custom_rules)) {
            if ($null -eq $cr) { continue }
            $it = New-Object System.Windows.Forms.ListViewItem([string]$cr.name)
            $it.SubItems.Add([string]$cr.direction) | Out-Null
            $it.SubItems.Add([string]$cr.protocol) | Out-Null
            $it.SubItems.Add([string]$cr.port) | Out-Null
            $it.SubItems.Add([string]$cr.remote_ip) | Out-Null
            $it.SubItems.Add([string]$cr.action) | Out-Null
            $lvFwRules.Items.Add($it) | Out-Null
        }
    }

    # Isi editor OpenSSH Server
    if ($null -ne $script:Config.openssh_server) {
        $sshCfg = $script:Config.openssh_server
        $txtSshPort.Text = if ($null -ne $sshCfg.port) { [string]$sshCfg.port } else { "22" }
        $txtSshUsers.Text = if ($null -ne $sshCfg.allowed_users) { (@($sshCfg.allowed_users) -join ", ") } else { "ITAdmin" }
        $txtSshSources.Text = if ($null -ne $sshCfg.allowed_sources) { (@($sshCfg.allowed_sources) -join ", ") } else { "LocalSubnet" }
        $chkSshPwAuth.Checked = if ($null -ne $sshCfg.allow_password_auth) { [bool]$sshCfg.allow_password_auth } else { $true }
        $txtSshKeys.Text = if ($null -ne $sshCfg.authorized_public_keys) { (@($sshCfg.authorized_public_keys) -join "`r`n") } else { "" }
    }

    # Isi ListView whitelist aplikasi
    $lvApps.Items.Clear()
    foreach ($app in @($script:Config.whitelisted_apps)) {
        if ($null -eq $app) { continue }
        foreach ($p in @($app.paths)) {
            if ([string]::IsNullOrWhiteSpace([string]$p)) { continue }
            $item = New-Object System.Windows.Forms.ListViewItem([string]$app.name)
            $item.SubItems.Add([string]$app.category) | Out-Null
            $item.SubItems.Add([string]$p) | Out-Null
            if (Test-Path $p) {
                $item.SubItems.Add("Ditemukan") | Out-Null
                $item.ForeColor = [System.Drawing.Color]::DarkGreen
            } else {
                $item.SubItems.Add("Belum Terinstal") | Out-Null
                $item.ForeColor = [System.Drawing.Color]::DimGray
            }
            $item.Tag = @{
                AllowCfa = if ($null -ne $app.allow_defender_cfa) { [bool]$app.allow_defender_cfa } else { $true }
                AllowFw  = if ($null -ne $app.allow_firewall)     { [bool]$app.allow_firewall }     else { $true }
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

    # 3. Chrome & Edge Policy
    $chrSt = Get-ChromePolicyStatus
    if ($chrSt.IsConfigured) {
        $edgeTag = if ($chrSt.EdgeConfigured) { "+Edge" } else { "" }
        $lblStatChrome.Text = "Aktif$edgeTag ($($chrSt.AllowlistCount) Allow)"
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

    # 6. Akun Kantor (ITAdmin & Operator)
    $admName = "ITAdmin"
    if ($null -ne $script:Config.admin_account -and $null -ne $script:Config.admin_account.username) {
        $admName = $script:Config.admin_account.username
    }
    $opName = $script:Config.operator_account.username
    $uAdm = Get-LocalUser -Name $admName -ErrorAction SilentlyContinue
    $uOp  = Get-LocalUser -Name $opName  -ErrorAction SilentlyContinue

    if ($null -eq $uAdm -and $null -eq $uOp) {
        $lblStatOperator.Text = "Belum Dibuat"
        $lblStatOperator.ForeColor = [System.Drawing.Color]::DimGray
    } elseif ($null -ne $uOp) {
        $adminGrp = Get-LocalGroupNameBySid -SidString "S-1-5-32-544"
        $members  = Get-LocalGroupMember -Group $adminGrp -ErrorAction SilentlyContinue
        $isOpAdm = $false
        foreach ($mem in $members) {
            if ($mem.Name -match "(^|\\)$([regex]::Escape($opName))$") { $isOpAdm = $true }
        }
        if ($isOpAdm) {
            $lblStatOperator.Text = "PERINGATAN: $opName Admin!"
            $lblStatOperator.ForeColor = [System.Drawing.Color]::DarkRed
        } elseif ($null -ne $uAdm) {
            $lblStatOperator.Text = "$admName & $opName OK"
            $lblStatOperator.ForeColor = [System.Drawing.Color]::DarkGreen
        } else {
            $lblStatOperator.Text = "$opName OK ($admName belum)"
            $lblStatOperator.ForeColor = [System.Drawing.Color]::DarkGoldenrod
        }
    } else {
        $lblStatOperator.Text = "$admName OK ($opName belum)"
        $lblStatOperator.ForeColor = [System.Drawing.Color]::DarkGoldenrod
    }

    # 7. OpenSSH Server
    try {
        $sshSt = Get-SshServerStatus
        $lblStatSsh.Text = $sshSt.Label
        if ($sshSt.ServiceStatus -eq "Running" -and $sshSt.IsHardened) {
            $lblStatSsh.ForeColor = [System.Drawing.Color]::DarkGreen
        } elseif ($sshSt.ServiceStatus -eq "Running") {
            $lblStatSsh.ForeColor = [System.Drawing.Color]::DarkGoldenrod
        } else {
            $lblStatSsh.ForeColor = [System.Drawing.Color]::DimGray
        }
    } catch {
        $lblStatSsh.Text = "Tidak Terbaca"
        $lblStatSsh.ForeColor = [System.Drawing.Color]::DimGray
    }

    # 8. Mode Dual JSON
    if (Test-Path $script:GuiLocalConfigPath) {
        $lblStatConfig.Text = "Dual JSON (config.local.json Aktif)"
        $lblStatConfig.ForeColor = [System.Drawing.Color]::DarkGreen
    } else {
        $lblStatConfig.Text = "Default (config.json)"
        $lblStatConfig.ForeColor = [System.Drawing.Color]::DimGray
    }
}

# ==============================================================================
# DIALOG INPUT PASSWORD AMAN UNTUK PEMBUATAN AKUN BARU (ITAdmin / Operator)
# ==============================================================================
function Show-AccountPasswordDialog {
    param(
        [bool]$NeedAdmin,
        [string]$AdminUsername,
        [bool]$NeedOperator,
        [string]$OperatorUsername
    )

    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "Atur Password Akun Kantor Baru"
    $dlg.StartPosition = "CenterParent"
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false
    $dlg.MinimizeBox = $false
    $dlg.BackColor = [System.Drawing.Color]::White
    $dlg.Font = $fontNormal

    $curY = 16
    $lblIntro = New-Object System.Windows.Forms.Label
    $lblIntro.Text = "Password TIDAK disimpan di config.json/Git demi keamanan.`r`nMasukkan password untuk akun baru di bawah ini (akun bawaan VM tidak diubah):"
    $lblIntro.Location = New-Object System.Drawing.Point(16, $curY)
    $lblIntro.Size = New-Object System.Drawing.Size(420, 36)
    $dlg.Controls.Add($lblIntro)
    $curY += 46

    $txtAdm1 = $null; $txtAdm2 = $null
    if ($NeedAdmin) {
        $lblA = New-Object System.Windows.Forms.Label
        $lblA.Text = "Password '$AdminUsername' (Administrator Kantor):"
        $lblA.Font = $fontBold
        $lblA.Location = New-Object System.Drawing.Point(16, $curY)
        $lblA.Size = New-Object System.Drawing.Size(400, 20)
        $dlg.Controls.Add($lblA)
        $curY += 22

        $txtAdm1 = New-Object System.Windows.Forms.TextBox
        $txtAdm1.UseSystemPasswordChar = $true
        $txtAdm1.Location = New-Object System.Drawing.Point(16, $curY)
        $txtAdm1.Size = New-Object System.Drawing.Size(410, 24)
        $dlg.Controls.Add($txtAdm1)
        $curY += 28

        $lblA2 = New-Object System.Windows.Forms.Label
        $lblA2.Text = "Ulangi Password '$AdminUsername':"
        $lblA2.Location = New-Object System.Drawing.Point(16, $curY)
        $lblA2.Size = New-Object System.Drawing.Size(400, 18)
        $dlg.Controls.Add($lblA2)
        $curY += 20

        $txtAdm2 = New-Object System.Windows.Forms.TextBox
        $txtAdm2.UseSystemPasswordChar = $true
        $txtAdm2.Location = New-Object System.Drawing.Point(16, $curY)
        $txtAdm2.Size = New-Object System.Drawing.Size(410, 24)
        $dlg.Controls.Add($txtAdm2)
        $curY += 36
    }

    $txtOp1 = $null; $txtOp2 = $null
    if ($NeedOperator) {
        $lblO = New-Object System.Windows.Forms.Label
        $lblO.Text = "Password '$OperatorUsername' (Standard User / Operator):"
        $lblO.Font = $fontBold
        $lblO.Location = New-Object System.Drawing.Point(16, $curY)
        $lblO.Size = New-Object System.Drawing.Size(400, 20)
        $dlg.Controls.Add($lblO)
        $curY += 22

        $txtOp1 = New-Object System.Windows.Forms.TextBox
        $txtOp1.UseSystemPasswordChar = $true
        $txtOp1.Location = New-Object System.Drawing.Point(16, $curY)
        $txtOp1.Size = New-Object System.Drawing.Size(410, 24)
        $dlg.Controls.Add($txtOp1)
        $curY += 28

        $lblO2 = New-Object System.Windows.Forms.Label
        $lblO2.Text = "Ulangi Password '$OperatorUsername':"
        $lblO2.Location = New-Object System.Drawing.Point(16, $curY)
        $lblO2.Size = New-Object System.Drawing.Size(400, 18)
        $dlg.Controls.Add($lblO2)
        $curY += 20

        $txtOp2 = New-Object System.Windows.Forms.TextBox
        $txtOp2.UseSystemPasswordChar = $true
        $txtOp2.Location = New-Object System.Drawing.Point(16, $curY)
        $txtOp2.Size = New-Object System.Drawing.Size(410, 24)
        $dlg.Controls.Add($txtOp2)
        $curY += 36
    }

    $btnOk = New-Object System.Windows.Forms.Button
    $btnOk.Text = "Lanjutkan"
    $btnOk.BackColor = $colorPrimary
    $btnOk.ForeColor = [System.Drawing.Color]::White
    $btnOk.FlatStyle = "Flat"
    $btnOk.Location = New-Object System.Drawing.Point(226, $curY)
    $btnOk.Size = New-Object System.Drawing.Size(100, 32)
    $dlg.Controls.Add($btnOk)

    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text = "Batal"
    $btnCancel.BackColor = $colorSecondary
    $btnCancel.ForeColor = [System.Drawing.Color]::White
    $btnCancel.FlatStyle = "Flat"
    $btnCancel.Location = New-Object System.Drawing.Point(334, $curY)
    $btnCancel.Size = New-Object System.Drawing.Size(92, 32)
    $dlg.Controls.Add($btnCancel)

    $dlg.Size = New-Object System.Drawing.Size(460, ($curY + 82))
    $dlg.AcceptButton = $btnOk
    $dlg.CancelButton = $btnCancel

    $res = @{
        Cancelled        = $true
        AdminPassword    = $null
        OperatorPassword = $null
    }

    $btnOk.Add_Click({
        if ($NeedAdmin) {
            if ($txtAdm1.Text.Length -lt 6) {
                [System.Windows.Forms.MessageBox]::Show("Password '$AdminUsername' minimal 6 karakter.", "Validasi", "OK", "Warning") | Out-Null
                return
            }
            if ($txtAdm1.Text -cne $txtAdm2.Text) {
                [System.Windows.Forms.MessageBox]::Show("Konfirmasi password '$AdminUsername' tidak cocok.", "Validasi", "OK", "Warning") | Out-Null
                return
            }
            $res.AdminPassword = ConvertTo-SecureString -String $txtAdm1.Text -AsPlainText -Force
            $txtAdm1.Text = ""
            $txtAdm2.Text = ""
        }
        if ($NeedOperator) {
            if ($txtOp1.Text.Length -lt 6) {
                [System.Windows.Forms.MessageBox]::Show("Password '$OperatorUsername' minimal 6 karakter.", "Validasi", "OK", "Warning") | Out-Null
                return
            }
            if ($txtOp1.Text -cne $txtOp2.Text) {
                [System.Windows.Forms.MessageBox]::Show("Konfirmasi password '$OperatorUsername' tidak cocok.", "Validasi", "OK", "Warning") | Out-Null
                return
            }
            $res.OperatorPassword = ConvertTo-SecureString -String $txtOp1.Text -AsPlainText -Force
            $txtOp1.Text = ""
            $txtOp2.Text = ""
        }
        $res.Cancelled = $false
        $dlg.DialogResult = [System.Windows.Forms.DialogResult]::OK
        $dlg.Close()
    })

    $btnCancel.Add_Click({
        $res.Cancelled = $true
        $dlg.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
        $dlg.Close()
    })

    [void]$dlg.ShowDialog($form)
    $dlg.Dispose()
    return $res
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
    $btnAddFwRule.Enabled    = $Enabled
    $btnDelFwRule.Enabled    = $Enabled
    $btnSaveNetLocal.Enabled  = $Enabled
    $btnApplyFwSsh.Enabled    = $Enabled
    $btnDisableSsh.Enabled    = $Enabled
    $btnBrowseApp.Enabled     = $Enabled
    $btnAddApp.Enabled        = $Enabled
    $btnDelApp.Enabled        = $Enabled
    $btnSaveAppsLocal.Enabled = $Enabled
    [System.Windows.Forms.Application]::DoEvents()
}

# ==============================================================================
# EVENT HANDLER TOMBOL
# ==============================================================================
$btnCopyDeviceId.Add_Click({
    try {
        [System.Windows.Forms.Clipboard]::SetText($script:SysInfo.DeviceId)
        $btnCopyDeviceId.Text = "Tersalin!"
        [System.Windows.Forms.MessageBox]::Show(
            ("Kode Unik PC (HWID) berhasil disalin ke Clipboard:`r`n`r`n{0}`r`n`r`nNama PC: {1}`r`nIP Utama: {2}`r`nMAC Utama: {3}`r`nHardware: {4} | RAM {5} | Disk C: {6}" -f `
                $script:SysInfo.DeviceId, $script:SysInfo.ComputerName, $script:SysInfo.PrimaryIp, `
                $script:SysInfo.PrimaryMac, $script:SysInfo.CpuSummary, $script:SysInfo.RamText, $script:SysInfo.DiskCSummary),
            "Kode Unik PC Tersalin",
            "OK",
            "Information"
        ) | Out-Null
        $btnCopyDeviceId.Text = "Salin ID"
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Gagal menyalin ke clipboard: $($_.Exception.Message)", "Error", "OK", "Error") | Out-Null
    }
})

$btnRefresh.Add_Click({
    $script:SysInfo = Get-SystemEnvironmentInfo
    $lblHwInfo.Text = ("HW: {0}  |  RAM: {1}  |  Disk C: {2}  |  IP: {3}  |  MAC: {4}" -f `
        $script:SysInfo.CpuSummary, $script:SysInfo.RamText, $script:SysInfo.DiskCSummary, `
        $script:SysInfo.PrimaryIp, $script:SysInfo.PrimaryMac)
    Update-DashboardStatus
    Populate-GuiFromConfig
})

$openLogsAction = {
    if (Test-Path $script:GuiLogsDir) {
        Start-Process explorer.exe $script:GuiLogsDir
    }
}
$btnOpenLogs.Add_Click($openLogsAction)
$btnOpenLogFolder2.Add_Click($openLogsAction)

$btnClearLog.Add_Click({
    $rtbLog.Clear()
})

# Browse file .exe untuk Whitelist Aplikasi
$btnBrowseApp.Add_Click({
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Title  = "Pilih File Aplikasi (.exe) untuk Whitelist"
    $ofd.Filter = "Aplikasi Executable (*.exe)|*.exe|Semua File (*.*)|*.*"
    if (Test-Path "C:\Program Files") {
        $ofd.InitialDirectory = "C:\Program Files"
    }
    if ($ofd.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) {
        $txtAppPath.Text = $ofd.FileName
        if ($txtAppName.Text.Trim() -eq "") {
            $txtAppName.Text = [System.IO.Path]::GetFileNameWithoutExtension($ofd.FileName)
        }
    }
    $ofd.Dispose()
})

# Tambah aplikasi baru ke ListView Whitelist Aplikasi
$btnAddApp.Add_Click({
    $aName = $txtAppName.Text.Trim()
    $aCat  = $cmbAppCat.Text.Trim()
    $aPath = $txtAppPath.Text.Trim()

    if ($aName -eq "" -or $aPath -eq "") {
        [System.Windows.Forms.MessageBox]::Show("Isi Nama Aplikasi dan Path File (.exe) terlebih dahulu (atau gunakan tombol Browse .exe).", "Validasi", "OK", "Warning") | Out-Null
        return
    }
    if ($aCat -eq "") { $aCat = "InternalApp" }

    # Cegah duplikat path yang sama
    foreach ($existing in $lvApps.Items) {
        if ($existing.SubItems[2].Text -ieq $aPath) {
            [System.Windows.Forms.MessageBox]::Show("Path aplikasi tersebut sudah ada di daftar whitelist.", "Duplikat", "OK", "Information") | Out-Null
            return
        }
    }

    $item = New-Object System.Windows.Forms.ListViewItem($aName)
    $item.SubItems.Add($aCat) | Out-Null
    $item.SubItems.Add($aPath) | Out-Null
    if (Test-Path $aPath) {
        $item.SubItems.Add("Ditemukan") | Out-Null
        $item.ForeColor = [System.Drawing.Color]::DarkGreen
    } else {
        $item.SubItems.Add("Belum Terinstal") | Out-Null
        $item.ForeColor = [System.Drawing.Color]::DimGray
    }
    $item.Tag = @{
        AllowCfa = [bool]$chkAppCfa.Checked
        AllowFw  = [bool]$chkAppFw.Checked
    }
    $lvApps.Items.Add($item) | Out-Null

    $txtAppName.Text = ""
    $txtAppPath.Text = ""
})

# Hapus baris terpilih dari Whitelist Aplikasi
$btnDelApp.Add_Click({
    if ($lvApps.SelectedItems.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Pilih baris aplikasi pada daftar terlebih dahulu untuk dihapus.", "Informasi", "OK", "Information") | Out-Null
        return
    }
    foreach ($sel in @($lvApps.SelectedItems)) {
        $lvApps.Items.Remove($sel)
    }
})

# Simpan daftar Whitelist Aplikasi ke config.local.json (Dual JSON)
$btnSaveAppsLocal.Add_Click({
    try {
        $grouped = New-Object System.Collections.Specialized.OrderedDictionary
        foreach ($it in $lvApps.Items) {
            $n   = $it.SubItems[0].Text
            $cat = $it.SubItems[1].Text
            $pth = $it.SubItems[2].Text
            $cfa = $true
            $fw  = $true
            if ($null -ne $it.Tag) {
                $cfa = [bool]$it.Tag.AllowCfa
                $fw  = [bool]$it.Tag.AllowFw
            }
            $key = "{0}|{1}|{2}|{3}" -f $n, $cat, $cfa, $fw
            if (-not $grouped.Contains($key)) {
                $grouped[$key] = [PSCustomObject]@{
                    name               = $n
                    category           = $cat
                    paths              = New-Object System.Collections.ArrayList
                    allow_defender_cfa = $cfa
                    allow_firewall     = $fw
                }
            }
            [void]$grouped[$key].paths.Add($pth)
        }

        $finalApps = @()
        foreach ($entry in $grouped.Values) {
            $finalApps += [PSCustomObject]@{
                name               = $entry.name
                category           = $entry.category
                paths              = @($entry.paths)
                allow_defender_cfa = $entry.allow_defender_cfa
                allow_firewall     = $entry.allow_firewall
            }
        }

        $script:Config | Add-Member -MemberType NoteProperty -Name "whitelisted_apps" -Value @($finalApps) -Force
        $partial = [PSCustomObject]@{
            whitelisted_apps = @($finalApps)
        }
        $savedPath = Save-LocalConfigOverride -BaseConfigPath $script:GuiConfigPath -PartialOverride $partial
        Update-DashboardStatus

        [System.Windows.Forms.MessageBox]::Show("Daftar Whitelist Aplikasi berhasil disimpan ke:`r`n$savedPath`r`n`r`nJalankan 'Terapkan Hardening' (atau Defender & Firewall) agar perubahan langsung berlaku di sistem.", "Tersimpan (Dual JSON)", "OK", "Information") | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Gagal menyimpan Whitelist Aplikasi: $($_.Exception.Message)", "Error", "OK", "Error") | Out-Null
    }
})

$btnEditLocalConfig.Add_Click({
    if (-not (Test-Path $script:GuiLocalConfigPath)) {
        $examplePath = Join-Path $script:GuiToolkitRoot "config.local.example.json"
        if (Test-Path $examplePath) {
            Copy-Item -Path $examplePath -Destination $script:GuiLocalConfigPath -Force
        } else {
            $initObj = [PSCustomObject]@{
                _keterangan = "Override konfigurasi lokal kantor (diabaikan oleh Git)."
            }
            $jsonInit = $initObj | ConvertTo-Json -Depth 5
            [System.IO.File]::WriteAllText($script:GuiLocalConfigPath, $jsonInit + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
        }
        Update-DashboardStatus
    }
    Start-Process notepad.exe $script:GuiLocalConfigPath
})

$btnEditConfig.Add_Click({
    if (Test-Path $script:GuiConfigPath) {
        Start-Process notepad.exe $script:GuiConfigPath
    }
})

$btnReloadConfig.Add_Click({
    if (Load-GuiConfig) {
        Populate-GuiFromConfig
        Update-DashboardStatus
        [System.Windows.Forms.MessageBox]::Show("Konfigurasi (config.json + config.local.json) berhasil dimuat ulang.", "Informasi", "OK", "Information") | Out-Null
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
    if (-not $chkSsh.Checked)        { $skip += "ssh" }

    # Jika bukan simulasi dan modul akun aktif, minta password hanya untuk akun baru yang belum ada di PC
    $secAdmPw = $null
    $secOpPw  = $null
    if (-not $isDry -and $chkOperator.Checked) {
        $admUser  = ""
        $needAdm  = $false
        if ($null -ne $script:Config.admin_account -and $script:Config.admin_account.ensure_admin_user_exists -eq $true) {
            $admUser = $script:Config.admin_account.username
            if ($admUser -ne "" -and $null -eq (Get-LocalUser -Name $admUser -ErrorAction SilentlyContinue)) {
                $needAdm = $true
            }
        }

        $opUser = ""
        $needOp = $false
        if ($null -ne $script:Config.operator_account -and $script:Config.operator_account.ensure_operator_user_exists -eq $true) {
            $opUser = $script:Config.operator_account.username
            if ($opUser -ne "" -and $null -eq (Get-LocalUser -Name $opUser -ErrorAction SilentlyContinue)) {
                $needOp = $true
            }
        }

        if ($needAdm -or $needOp) {
            $pwRes = Show-AccountPasswordDialog -NeedAdmin $needAdm -AdminUsername $admUser -NeedOperator $needOp -OperatorUsername $opUser
            if ($pwRes.Cancelled) {
                return
            }
            $secAdmPw = $pwRes.AdminPassword
            $secOpPw  = $pwRes.OperatorPassword
        }
    }

    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false

    try {
        $ok = Invoke-HardeningAll `
            -ConfigFilePath $script:GuiConfigPath `
            -DryRun:$isDry `
            -SkipModules $skip `
            -OverrideUsbMode $cmbUsbModeMain.SelectedItem.ToString() `
            -OverrideChromeMode $cmbChromeModeMain.SelectedItem.ToString() `
            -AdminPassword $secAdmPw `
            -OperatorPassword $secOpPw `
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
        "Apakah Anda yakin ingin mengembalikan seluruh pengaturan keamanan (USB, Chrome, OpenSSH, WSH, UAC, Office, Defender CFA, Firewall) ke default Windows?`r`n`r`nAkun ITAdmin & Operator TIDAK akan dihapus otomatis demi keamanan data.",
        "Konfirmasi Safe Rollback",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )
    if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false

    try {
        $ok = Invoke-HardeningRollback `
            -ConfigFilePath $script:GuiConfigPath `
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

# Aksi Cepat USB (menghormati block_wpd_mobile_mtp dari config)
$runQuickUsb = {
    param([string]$TargetMode)
    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        $blockMtp = $true
        if ($null -ne $script:Config.usb_storage -and $null -ne $script:Config.usb_storage.block_wpd_mobile_mtp) {
            $blockMtp = [bool]$script:Config.usb_storage.block_wpd_mobile_mtp
        }
        $ok = Set-UsbStoragePolicy -Mode $TargetMode -BlockMobileMtp:$blockMtp -DryRun:$chkDryRun.Checked -LogCallback $script:GuiLogCallback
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

# Simpan daftar URL Chrome ke config.local.json (Dual JSON - aman untuk Git)
$btnSaveChrome.Add_Click({
    try {
        $allowLines = @($txtChromeAllow.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
        $blockLines = @($txtChromeBlock.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })

        $script:Config.chrome_policy.url_allowlist = $allowLines
        $script:Config.chrome_policy.url_blocklist = $blockLines
        $script:Config.chrome_policy.mode          = $cmbChromeModeMain.SelectedItem.ToString()

        $partial = [PSCustomObject]@{
            chrome_policy = [PSCustomObject]@{
                mode          = $script:Config.chrome_policy.mode
                url_allowlist = @($allowLines)
                url_blocklist = @($blockLines)
            }
        }
        $savedPath = Save-LocalConfigOverride -BaseConfigPath $script:GuiConfigPath -PartialOverride $partial
        Update-DashboardStatus

        [System.Windows.Forms.MessageBox]::Show("Pengaturan Chrome berhasil disimpan ke:`r`n$savedPath`r`n`r`nFile config.json default tetap bersih untuk Git.", "Tersimpan (Dual JSON)", "OK", "Information") | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Gagal menyimpan config.local.json: $($_.Exception.Message)", "Error", "OK", "Error") | Out-Null
    }
})

# Fungsi bantu baca editor Firewall & OpenSSH dari Tab 3 ke objek $script:Config
function Sync-NetTabToConfig {
    $rules = @()
    foreach ($it in $lvFwRules.Items) {
        $rules += [PSCustomObject]@{
            name      = $it.SubItems[0].Text
            direction = $it.SubItems[1].Text
            protocol  = $it.SubItems[2].Text
            port      = $it.SubItems[3].Text
            remote_ip = $it.SubItems[4].Text
            action    = $it.SubItems[5].Text
            enabled   = $true
        }
    }
    $script:Config.firewall | Add-Member -MemberType NoteProperty -Name "custom_rules" -Value @($rules) -Force

    $sshPortNum = 22
    $parsedPort = 0
    if ([int]::TryParse($txtSshPort.Text.Trim(), [ref]$parsedPort) -and $parsedPort -ge 1 -and $parsedPort -le 65535) {
        $sshPortNum = $parsedPort
    }
    $sshUsers = @($txtSshUsers.Text -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    if ($sshUsers.Count -eq 0) { $sshUsers = @("ITAdmin") }

    $sshSources = @($txtSshSources.Text -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    if ($sshSources.Count -eq 0) { $sshSources = @("LocalSubnet") }

    $sshKeys = @($txtSshKeys.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" -and $_ -notmatch "^#" })

    $sshObj = [PSCustomObject]@{
        port                     = $sshPortNum
        default_shell_powershell = $true
        allow_password_auth      = [bool]$chkSshPwAuth.Checked
        allowed_users            = @($sshUsers)
        allowed_sources          = @($sshSources)
        authorized_public_keys   = @($sshKeys)
    }
    $script:Config | Add-Member -MemberType NoteProperty -Name "openssh_server" -Value $sshObj -Force

    return [PSCustomObject]@{
        firewall = [PSCustomObject]@{
            custom_rules = @($rules)
        }
        openssh_server = $sshObj
    }
}

# Tambah aturan Custom Firewall ke ListView
$btnAddFwRule.Add_Click({
    $rName = $txtFwName.Text.Trim()
    if ($rName -eq "") {
        [System.Windows.Forms.MessageBox]::Show("Masukkan Nama Aturan terlebih dahulu (misal: Server Ubuntu SMB).", "Validasi", "OK", "Warning") | Out-Null
        return
    }
    $rPort = $txtFwPort.Text.Trim()
    if ($rPort -eq "") { $rPort = "Any" }
    $rIp = $txtFwIp.Text.Trim()
    if ($rIp -eq "") { $rIp = "Any" }

    $it = New-Object System.Windows.Forms.ListViewItem($rName)
    $it.SubItems.Add($cmbFwDir.SelectedItem.ToString()) | Out-Null
    $it.SubItems.Add($cmbFwProto.SelectedItem.ToString()) | Out-Null
    $it.SubItems.Add($rPort) | Out-Null
    $it.SubItems.Add($rIp) | Out-Null
    $it.SubItems.Add($cmbFwAction.SelectedItem.ToString()) | Out-Null
    $lvFwRules.Items.Add($it) | Out-Null

    $txtFwName.Text = ""
})

# Hapus aturan Custom Firewall terpilih
$btnDelFwRule.Add_Click({
    if ($lvFwRules.SelectedItems.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Pilih satu aturan pada daftar terlebih dahulu untuk dihapus.", "Informasi", "OK", "Information") | Out-Null
        return
    }
    foreach ($sel in @($lvFwRules.SelectedItems)) {
        $lvFwRules.Items.Remove($sel)
    }
})

# Simpan Custom Firewall & OpenSSH ke config.local.json
$btnSaveNetLocal.Add_Click({
    try {
        $partial = Sync-NetTabToConfig
        $savedPath = Save-LocalConfigOverride -BaseConfigPath $script:GuiConfigPath -PartialOverride $partial
        Update-DashboardStatus
        [System.Windows.Forms.MessageBox]::Show("Aturan IP/Port Firewall & OpenSSH berhasil disimpan ke:`r`n$savedPath`r`n`r`nAman untuk git pull karena config.local.json diabaikan oleh Git.", "Tersimpan (Dual JSON)", "OK", "Information") | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Gagal menyimpan config.local.json: $($_.Exception.Message)", "Error", "OK", "Error") | Out-Null
    }
})

# Terapkan Firewall & OpenSSH saja langsung dari Tab 3
$btnApplyFwSsh.Add_Click({
    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        $null = Sync-NetTabToConfig
        $isDry = $chkDryRun.Checked
        Invoke-FirewallHardening -Config $script:Config -DryRun:$isDry -Callback $script:GuiLogCallback
        $fallbackAdm = "ITAdmin"
        if ($null -ne $script:Config.admin_account -and $null -ne $script:Config.admin_account.username) {
            $fallbackAdm = $script:Config.admin_account.username
        }
        Set-SshServerPolicy -SshConfig $script:Config.openssh_server -FallbackAdminUser $fallbackAdm -DryRun:$isDry -LogCallback $script:GuiLogCallback | Out-Null
        Update-DashboardStatus
    } finally {
        Set-ButtonsEnabled $true
    }
})

# Nonaktifkan OpenSSH saja dari Tab 3
$btnDisableSsh.Add_Click({
    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        Disable-SshServerPolicy -DryRun:$chkDryRun.Checked -LogCallback $script:GuiLogCallback | Out-Null
        Update-DashboardStatus
    } finally {
        Set-ButtonsEnabled $true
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
