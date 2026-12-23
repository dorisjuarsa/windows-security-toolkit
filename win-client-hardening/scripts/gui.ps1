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
$script:GuiBackupsDir      = Join-Path $script:GuiToolkitRoot "backups"

if (-not (Test-Path $script:GuiLogsDir)) {
    New-Item -Path $script:GuiLogsDir -ItemType Directory -Force | Out-Null
}
if (-not (Test-Path $script:GuiBackupsDir)) {
    New-Item -Path $script:GuiBackupsDir -ItemType Directory -Force | Out-Null
}

# Muat semua modul engine (dot-source)
# Catatan: gunakan nama variabel berawalan Gui* agar tidak tertimpa param() modul yang di-dot-source
. (Join-Path $guiScriptDir "usb_control.ps1")
. (Join-Path $guiScriptDir "chrome_policy.ps1")
. (Join-Path $guiScriptDir "ssh_control.ps1")
. (Join-Path $guiScriptDir "scan_system.ps1")
. (Join-Path $guiScriptDir "snapshot_manager.ps1")
. (Join-Path $guiScriptDir "user_manager.ps1")
. (Join-Path $guiScriptDir "apply_hardening.ps1")
. (Join-Path $guiScriptDir "rollback.ps1")
. (Join-Path $guiScriptDir "utility_tweak.ps1")
. (Join-Path $guiScriptDir "update_checker.ps1")

# ==============================================================================
# INISIALISASI DATA SISTEM, LIVE STATE & KONFIGURASI
# ==============================================================================
$script:SysInfo   = Get-SystemEnvironmentInfo
$script:LiveState = $null
$script:Config    = $null
$script:Snapshots = @()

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
$fontItalic     = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Italic)
$fontMono       = New-Object System.Drawing.Font("Consolas", 9, [System.Drawing.FontStyle]::Regular)

# ==============================================================================
# FORM UTAMA
# ==============================================================================
$form = New-Object System.Windows.Forms.Form
$form.Text = "Windows 10/11 Client Security Hardening Toolkit v2.2.3"
$form.ClientSize = New-Object System.Drawing.Size(1080, 740)
$form.MinimumSize = New-Object System.Drawing.Size(960, 740)
$form.StartPosition = "CenterScreen"
$form.FormBorderStyle = "Sizable"
$form.MaximizeBox = $true
$form.BackColor = $colorBgMain
$form.Font = $fontNormal

# ==============================================================================
# PANEL HEADER ATAS (INFO OS, EDISI PRO/HOME, VIRTUALBOX, DEVICE ID & HARDWARE)
# ==============================================================================
$pnlHeader = New-Object System.Windows.Forms.Panel
$pnlHeader.Location = New-Object System.Drawing.Point(0, 0)
$pnlHeader.Size = New-Object System.Drawing.Size(1080, 92)
$pnlHeader.BackColor = $colorHeaderBg
$form.Controls.Add($pnlHeader)

$lblTitle = New-Object System.Windows.Forms.Label
$lblTitle.Text = "Windows 10/11 Client Security Hardening Toolkit v2.2"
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
$lblDeviceId.Location = New-Object System.Drawing.Point(796, 13)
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
$btnCopyDeviceId.Location = New-Object System.Drawing.Point(988, 11)
$btnCopyDeviceId.Size = New-Object System.Drawing.Size(74, 24)
$pnlHeader.Controls.Add($btnCopyDeviceId)

$btnCheckUpdate = New-Object System.Windows.Forms.Button
$btnCheckUpdate.Text = "Cek Update..."
$btnCheckUpdate.Font = New-Object System.Drawing.Font("Segoe UI", 8, [System.Drawing.FontStyle]::Bold)
$btnCheckUpdate.BackColor = [System.Drawing.Color]::FromArgb(51, 65, 85)
$btnCheckUpdate.ForeColor = [System.Drawing.Color]::FromArgb(226, 232, 240)
$btnCheckUpdate.FlatStyle = "Flat"
$btnCheckUpdate.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(100, 116, 139)
$btnCheckUpdate.Location = New-Object System.Drawing.Point(916, 42)
$btnCheckUpdate.Size = New-Object System.Drawing.Size(146, 26)
$pnlHeader.Controls.Add($btnCheckUpdate)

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
$grpStatus.Size = New-Object System.Drawing.Size(1048, 108)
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
# TAB CONTROL UTAMA (7 TAB RINGKAS: 2-ARAH LIVE STATE, USER, BACKUP & ROLLBACK)
# ==============================================================================
$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Location = New-Object System.Drawing.Point(16, 212)
$tabs.Size = New-Object System.Drawing.Size(1048, 518)
$tabs.Font = $fontNormal
$form.Controls.Add($tabs)

$tabMain    = New-Object System.Windows.Forms.TabPage("Hardening Utama")
$tabUsers   = New-Object System.Windows.Forms.TabPage("Manajemen User")
$tabUsbChr  = New-Object System.Windows.Forms.TabPage("USB & Chrome")
$tabNet     = New-Object System.Windows.Forms.TabPage("Firewall & SSH")
$tabApps    = New-Object System.Windows.Forms.TabPage("Whitelist App")
$tabUtility = New-Object System.Windows.Forms.TabPage("Optimasi & Utility")
$tabRestore = New-Object System.Windows.Forms.TabPage("Backup & Rollback")
$tabLogs    = New-Object System.Windows.Forms.TabPage("Log Eksekusi")

$tabMain.BackColor    = $colorCardBg
$tabUsers.BackColor   = $colorCardBg
$tabUsbChr.BackColor  = $colorCardBg
$tabNet.BackColor     = $colorCardBg
$tabApps.BackColor    = $colorCardBg
$tabUtility.BackColor = $colorCardBg
$tabRestore.BackColor = $colorCardBg
$tabLogs.BackColor    = $colorCardBg

$tabs.TabPages.Add($tabMain)
$tabs.TabPages.Add($tabUsers)
$tabs.TabPages.Add($tabUsbChr)
$tabs.TabPages.Add($tabNet)
$tabs.TabPages.Add($tabApps)
$tabs.TabPages.Add($tabUtility)
$tabs.TabPages.Add($tabRestore)
$tabs.TabPages.Add($tabLogs)

# Penting di WinForms: set ukuran awal setiap TabPage sebelum Anchor Bottom dipasang,
# agar tab yang belum pernah diklik tidak menggeser tombol bawah keluar layar saat dibuka pertama kali
foreach ($tp in @($tabMain, $tabUsers, $tabUsbChr, $tabNet, $tabApps, $tabUtility, $tabRestore, $tabLogs)) {
    $tp.Size = New-Object System.Drawing.Size(1040, 492)
}

# ==============================================================================
# TAB 1: HARDENING UTAMA
# ==============================================================================
$grpModules = New-Object System.Windows.Forms.GroupBox
$grpModules.Text = "Modul Keamanan (Centang = Diterapkan saat Klik 'Terapkan Perubahan' | Tag [...] = Status PC Saat Ini)"
$grpModules.Font = $fontBold
$grpModules.Location = New-Object System.Drawing.Point(14, 14)
$grpModules.Size = New-Object System.Drawing.Size(1012, 318)
$tabMain.Controls.Add($grpModules)

function New-ModuleCheckbox {
    param([int]$X, [int]$Y, [string]$Text, [bool]$Checked)
    $cb = New-Object System.Windows.Forms.CheckBox
    $cb.Text = $Text
    $cb.UseMnemonic = $false
    $cb.Font = $fontNormal
    $cb.Checked = $Checked
    $cb.Location = New-Object System.Drawing.Point($X, $Y)
    $cb.Size = New-Object System.Drawing.Size(968, 24)
    $grpModules.Controls.Add($cb)
    return $cb
}

$m = $script:Config.modules
$chkOperator   = New-ModuleCheckbox -X 18 -Y 28  -Text "1. Akun Kantor (Service & Operator + Role-Based RestrictRun, Blokir CMD/Regedit)" -Checked ([bool]$m.enable_operator_account_hardening)
$chkUac        = New-ModuleCheckbox -X 18 -Y 58  -Text "2. Hardening UAC (Wajib password Service di Secure Desktop)" -Checked ([bool]$m.enable_uac_hardening)
$chkRansomware = New-ModuleCheckbox -X 18 -Y 88  -Text "3. Anti-Ransomware (Blokir WSH, SMBv1, AutoRun, LLMNR), Auto Screen Lock & Kunci ACL" -Checked ([bool]$m.enable_ransomware_script_protection)
$chkOffice     = New-ModuleCheckbox -X 18 -Y 118 -Text "4. Keamanan Macro & Protected View Microsoft Office 2021" -Checked ([bool]$m.enable_office_macro_hardening)
$chkDefender   = New-ModuleCheckbox -X 18 -Y 148 -Text "5. Windows Defender CFA + Whitelist (Accurate, Office 2021, AnyDesk)" -Checked ([bool]$m.enable_defender_cfa)
$chkFirewall   = New-ModuleCheckbox -X 18 -Y 178 -Text "6. Windows Firewall (Blokir SMB 445 Inbound, Izinkan Accurate 3050 & AnyDesk 7070)" -Checked ([bool]$m.enable_firewall_hardening)
$chkUsb        = New-ModuleCheckbox -X 18 -Y 208 -Text "7. Kontrol USB Storage & HP/MTP (Mouse/Keyboard Aman) -> Target:" -Checked ([bool]$m.enable_usb_control)
$chkUsb.Size   = New-Object System.Drawing.Size(680, 24)
$chkChrome     = New-ModuleCheckbox -X 18 -Y 242 -Text "8. Kebijakan Browser Chrome & Edge (Khusus Role Operator: Whitelist-Only, Service Bebas)" -Checked ([bool]$m.enable_chrome_policy)
$chkSsh        = New-ModuleCheckbox -X 18 -Y 276 -Text "9. OpenSSH Server (Remote Service IT via SSH - Hanya Service & Firewall Terbatas)" -Checked ([bool]$m.enable_openssh_server)

$cmbUsbModeMain = New-Object System.Windows.Forms.ComboBox
$cmbUsbModeMain.DropDownStyle = "DropDownList"
$cmbUsbModeMain.Location = New-Object System.Drawing.Point(724, 208)
$cmbUsbModeMain.Size = New-Object System.Drawing.Size(264, 24)
$cmbUsbModeMain.Items.AddRange(@("Disable", "ReadOnly", "Enable"))
$cmbUsbModeMain.SelectedItem = $script:Config.usb_storage.mode
if ($cmbUsbModeMain.SelectedIndex -lt 0) { $cmbUsbModeMain.SelectedIndex = 0 }
$grpModules.Controls.Add($cmbUsbModeMain)

# Baris Opsi: Mode Simulasi (Dry-Run) + Mode Simpan Daftar (Merge vs Replace)
$chkDryRun = New-Object System.Windows.Forms.CheckBox
$chkDryRun.Text = "Mode Simulasi (Dry-Run) - Uji coba aman tanpa ubah sistem"
$chkDryRun.UseMnemonic = $false
$chkDryRun.Font = $fontBold
$chkDryRun.ForeColor = [System.Drawing.Color]::FromArgb(3, 105, 161)
$chkDryRun.Location = New-Object System.Drawing.Point(18, 340)
$chkDryRun.Size = New-Object System.Drawing.Size(430, 24)
$chkDryRun.Checked = $false
$tabMain.Controls.Add($chkDryRun)

$lblListMode = New-Object System.Windows.Forms.Label
$lblListMode.Text = "Mode Daftar (Chrome/FW):"
$lblListMode.Font = $fontNormal
$lblListMode.Location = New-Object System.Drawing.Point(456, 342)
$lblListMode.Size = New-Object System.Drawing.Size(164, 20)
$tabMain.Controls.Add($lblListMode)

$cmbListApplyMode = New-Object System.Windows.Forms.ComboBox
$cmbListApplyMode.DropDownStyle = "DropDownList"
$cmbListApplyMode.Location = New-Object System.Drawing.Point(622, 339)
$cmbListApplyMode.Size = New-Object System.Drawing.Size(244, 24)
$cmbListApplyMode.Items.AddRange(@("Merge (Gabung - Aman)", "Replace (Samakan Template)"))
$cmbListApplyMode.SelectedIndex = 0
$tabMain.Controls.Add($cmbListApplyMode)

# Tombol Aksi Utama Tab 1
$btnApply = New-Object System.Windows.Forms.Button
$btnApply.Text = "Terapkan Perubahan"
$btnApply.Font = $fontBold
$btnApply.BackColor = $colorPrimary
$btnApply.ForeColor = [System.Drawing.Color]::White
$btnApply.FlatStyle = "Flat"
$btnApply.Location = New-Object System.Drawing.Point(18, 374)
$btnApply.Size = New-Object System.Drawing.Size(186, 40)
$tabMain.Controls.Add($btnApply)

$btnScanLive = New-Object System.Windows.Forms.Button
$btnScanLive.Text = "Scan Kondisi PC (Live)"
$btnScanLive.Font = $fontNormal
$btnScanLive.BackColor = [System.Drawing.Color]::FromArgb(3, 105, 161)
$btnScanLive.ForeColor = [System.Drawing.Color]::White
$btnScanLive.FlatStyle = "Flat"
$btnScanLive.Location = New-Object System.Drawing.Point(214, 374)
$btnScanLive.Size = New-Object System.Drawing.Size(166, 40)
$tabMain.Controls.Add($btnScanLive)

$btnLoadTemplate = New-Object System.Windows.Forms.Button
$btnLoadTemplate.Text = "Muat Template Kantor"
$btnLoadTemplate.Font = $fontNormal
$btnLoadTemplate.BackColor = $colorWarning
$btnLoadTemplate.ForeColor = [System.Drawing.Color]::White
$btnLoadTemplate.FlatStyle = "Flat"
$btnLoadTemplate.Location = New-Object System.Drawing.Point(390, 374)
$btnLoadTemplate.Size = New-Object System.Drawing.Size(166, 40)
$tabMain.Controls.Add($btnLoadTemplate)

$btnGoRestore = New-Object System.Windows.Forms.Button
$btnGoRestore.Text = "Backup & Rollback >>"
$btnGoRestore.Font = $fontBold
$btnGoRestore.BackColor = $colorDanger
$btnGoRestore.ForeColor = [System.Drawing.Color]::White
$btnGoRestore.FlatStyle = "Flat"
$btnGoRestore.Location = New-Object System.Drawing.Point(566, 374)
$btnGoRestore.Size = New-Object System.Drawing.Size(156, 40)
$tabMain.Controls.Add($btnGoRestore)

$btnRefresh = New-Object System.Windows.Forms.Button
$btnRefresh.Text = "Refresh"
$btnRefresh.Font = $fontNormal
$btnRefresh.BackColor = $colorSecondary
$btnRefresh.ForeColor = [System.Drawing.Color]::White
$btnRefresh.FlatStyle = "Flat"
$btnRefresh.Location = New-Object System.Drawing.Point(732, 374)
$btnRefresh.Size = New-Object System.Drawing.Size(64, 40)
$tabMain.Controls.Add($btnRefresh)

$btnOpenLogs = New-Object System.Windows.Forms.Button
$btnOpenLogs.Text = "Logs"
$btnOpenLogs.Font = $fontNormal
$btnOpenLogs.BackColor = $colorSecondary
$btnOpenLogs.ForeColor = [System.Drawing.Color]::White
$btnOpenLogs.FlatStyle = "Flat"
$btnOpenLogs.Location = New-Object System.Drawing.Point(804, 374)
$btnOpenLogs.Size = New-Object System.Drawing.Size(62, 40)
$tabMain.Controls.Add($btnOpenLogs)

$lblNoteMain = New-Object System.Windows.Forms.Label
$lblNoteMain.Text = "Safety v2.2: Backup lengkap (Registry .reg + Firewall .wfw + State) wajib tersimpan di folder backups\ sebelum perubahan ditulis."
$lblNoteMain.ForeColor = [System.Drawing.Color]::DimGray
$lblNoteMain.Location = New-Object System.Drawing.Point(18, 424)
$lblNoteMain.Size = New-Object System.Drawing.Size(850, 22)
$tabMain.Controls.Add($lblNoteMain)

# ==============================================================================
# TAB USB & CHROME (USB: CHECKBOX STATE | BROWSER: TABEL 1 KOLOM WHITELIST-ONLY)
# ==============================================================================
$grpUsbQuick = New-Object System.Windows.Forms.GroupBox
$grpUsbQuick.Text = "Kontrol USB Storage & Transfer File HP/MTP (Sinkron dengan Status PC)"
$grpUsbQuick.Font = $fontBold
$grpUsbQuick.Location = New-Object System.Drawing.Point(14, 10)
$grpUsbQuick.Size = New-Object System.Drawing.Size(1012, 126)
$tabUsbChr.Controls.Add($grpUsbQuick)

$chkUsbBlock = New-Object System.Windows.Forms.CheckBox
$chkUsbBlock.Text = "Blokir USB Storage (Flashdisk / HDD Eksternal)"
$chkUsbBlock.UseMnemonic = $false
$chkUsbBlock.Font = $fontBold
$chkUsbBlock.Location = New-Object System.Drawing.Point(18, 24)
$chkUsbBlock.Size = New-Object System.Drawing.Size(480, 22)
$grpUsbQuick.Controls.Add($chkUsbBlock)

$chkUsbReadOnly = New-Object System.Windows.Forms.CheckBox
$chkUsbReadOnly.Text = "Izinkan Hanya Baca saja (Read-Only / tetap blokir copy data keluar)"
$chkUsbReadOnly.UseMnemonic = $false
$chkUsbReadOnly.Font = $fontNormal
$chkUsbReadOnly.Location = New-Object System.Drawing.Point(42, 48)
$chkUsbReadOnly.Size = New-Object System.Drawing.Size(500, 22)
$grpUsbQuick.Controls.Add($chkUsbReadOnly)

$chkUsbBlockMtp = New-Object System.Windows.Forms.CheckBox
$chkUsbBlockMtp.Text = "Blokir Transfer File HP via Kabel USB (MTP/WPD - Charge tetap bisa)"
$chkUsbBlockMtp.UseMnemonic = $false
$chkUsbBlockMtp.Font = $fontNormal
$chkUsbBlockMtp.Checked = $true
$chkUsbBlockMtp.Location = New-Object System.Drawing.Point(18, 72)
$chkUsbBlockMtp.Size = New-Object System.Drawing.Size(520, 22)
$grpUsbQuick.Controls.Add($chkUsbBlockMtp)

$lblUsbLiveBadge = New-Object System.Windows.Forms.Label
$lblUsbLiveBadge.Text = "STATUS PC: Memuat..."
$lblUsbLiveBadge.Font = $fontBold
$lblUsbLiveBadge.TextAlign = "MiddleCenter"
$lblUsbLiveBadge.BorderStyle = "FixedSingle"
$lblUsbLiveBadge.BackColor = [System.Drawing.Color]::FromArgb(241, 245, 249)
$lblUsbLiveBadge.Location = New-Object System.Drawing.Point(706, 22)
$lblUsbLiveBadge.Size = New-Object System.Drawing.Size(288, 30)
$grpUsbQuick.Controls.Add($lblUsbLiveBadge)

$btnApplyUsb = New-Object System.Windows.Forms.Button
$btnApplyUsb.Text = "Terapkan Kebijakan USB"
$btnApplyUsb.Font = $fontBold
$btnApplyUsb.BackColor = $colorPrimary
$btnApplyUsb.ForeColor = [System.Drawing.Color]::White
$btnApplyUsb.FlatStyle = "Flat"
$btnApplyUsb.Location = New-Object System.Drawing.Point(706, 58)
$btnApplyUsb.Size = New-Object System.Drawing.Size(288, 36)
$grpUsbQuick.Controls.Add($btnApplyUsb)

$lblUsbNote = New-Object System.Windows.Forms.Label
$lblUsbNote.Text = "Aman: Hanya memengaruhi USB Mass Storage & MTP. Keyboard, mouse, printer, dan barcode scanner USB tetap normal."
$lblUsbNote.Font = $fontNormal
$lblUsbNote.ForeColor = [System.Drawing.Color]::DimGray
$lblUsbNote.Location = New-Object System.Drawing.Point(18, 100)
$lblUsbNote.Size = New-Object System.Drawing.Size(960, 20)
$grpUsbQuick.Controls.Add($lblUsbNote)

# GroupBox Google Chrome & Edge Policy Editor (STRICT WHITELIST-ONLY - TABEL 1 KOLOM TANPA TEXTAREA)
$grpChromeQuick = New-Object System.Windows.Forms.GroupBox
$grpChromeQuick.Text = "Kebijakan Browser Google Chrome & Microsoft Edge (Khusus Role Operator - Service Bebas 100%)"
$grpChromeQuick.Font = $fontBold
$grpChromeQuick.Location = New-Object System.Drawing.Point(14, 142)
$grpChromeQuick.Size = New-Object System.Drawing.Size(1012, 336)
$tabUsbChr.Controls.Add($grpChromeQuick)

$lblChromeModeBanner = New-Object System.Windows.Forms.Label
$lblChromeModeBanner.Text = "Mode Ketat Khusus Operator: SEMUA situs internet ('*') diblokir pada akun Operator kecuali tabel URL Allowlist. Akun Service 100% BEBAS browsing."
$lblChromeModeBanner.Font = $fontNormal
$lblChromeModeBanner.ForeColor = [System.Drawing.Color]::FromArgb(15, 118, 110)
$lblChromeModeBanner.Location = New-Object System.Drawing.Point(18, 22)
$lblChromeModeBanner.Size = New-Object System.Drawing.Size(970, 20)
$grpChromeQuick.Controls.Add($lblChromeModeBanner)

# Kiri: URL Allowlist (Input + Tambah/Hapus + Tabel 1 Kolom)
$lblAllowUrl = New-Object System.Windows.Forms.Label
$lblAllowUrl.Text = "URL Allowlist (Situs Diizinkan - ketik domain lalu Enter / '+ Tambah'):"
$lblAllowUrl.Font = $fontBold
$lblAllowUrl.Location = New-Object System.Drawing.Point(18, 44)
$lblAllowUrl.Size = New-Object System.Drawing.Size(530, 18)
$grpChromeQuick.Controls.Add($lblAllowUrl)

$txtChromeUrlInput = New-Object System.Windows.Forms.TextBox
$txtChromeUrlInput.Font = $fontMono
$txtChromeUrlInput.Location = New-Object System.Drawing.Point(18, 64)
$txtChromeUrlInput.Size = New-Object System.Drawing.Size(378, 24)
$grpChromeQuick.Controls.Add($txtChromeUrlInput)

$btnChromeUrlAdd = New-Object System.Windows.Forms.Button
$btnChromeUrlAdd.Text = "+ Tambah"
$btnChromeUrlAdd.Font = $fontNormal
$btnChromeUrlAdd.BackColor = $colorPrimary
$btnChromeUrlAdd.ForeColor = [System.Drawing.Color]::White
$btnChromeUrlAdd.FlatStyle = "Flat"
$btnChromeUrlAdd.Location = New-Object System.Drawing.Point(402, 63)
$btnChromeUrlAdd.Size = New-Object System.Drawing.Size(76, 26)
$grpChromeQuick.Controls.Add($btnChromeUrlAdd)

$btnChromeUrlDel = New-Object System.Windows.Forms.Button
$btnChromeUrlDel.Text = "Hapus"
$btnChromeUrlDel.Font = $fontNormal
$btnChromeUrlDel.BackColor = $colorDanger
$btnChromeUrlDel.ForeColor = [System.Drawing.Color]::White
$btnChromeUrlDel.FlatStyle = "Flat"
$btnChromeUrlDel.Location = New-Object System.Drawing.Point(484, 63)
$btnChromeUrlDel.Size = New-Object System.Drawing.Size(64, 26)
$grpChromeQuick.Controls.Add($btnChromeUrlDel)

$lvChromeAllow = New-Object System.Windows.Forms.ListView
$lvChromeAllow.View = "Details"
$lvChromeAllow.FullRowSelect = $true
$lvChromeAllow.GridLines = $true
$lvChromeAllow.Font = $fontMono
$lvChromeAllow.Location = New-Object System.Drawing.Point(18, 94)
$lvChromeAllow.Size = New-Object System.Drawing.Size(530, 184)
$lvChromeAllow.Columns.Add("Domain / URL Diizinkan", 502) | Out-Null
$grpChromeQuick.Controls.Add($lvChromeAllow)

# Kanan: Extension Allowlist (Input + Tambah/Hapus + Tabel 1 Kolom)
$lblExtAllow = New-Object System.Windows.Forms.Label
$lblExtAllow.Text = "Extension Allowlist (ID Ekstensi 32 huruf):"
$lblExtAllow.Font = $fontBold
$lblExtAllow.Location = New-Object System.Drawing.Point(568, 44)
$lblExtAllow.Size = New-Object System.Drawing.Size(426, 18)
$grpChromeQuick.Controls.Add($lblExtAllow)

$txtChromeExtInput = New-Object System.Windows.Forms.TextBox
$txtChromeExtInput.Font = $fontMono
$txtChromeExtInput.Location = New-Object System.Drawing.Point(568, 64)
$txtChromeExtInput.Size = New-Object System.Drawing.Size(274, 24)
$grpChromeQuick.Controls.Add($txtChromeExtInput)

$btnChromeExtAdd = New-Object System.Windows.Forms.Button
$btnChromeExtAdd.Text = "+ Tambah"
$btnChromeExtAdd.Font = $fontNormal
$btnChromeExtAdd.BackColor = $colorPrimary
$btnChromeExtAdd.ForeColor = [System.Drawing.Color]::White
$btnChromeExtAdd.FlatStyle = "Flat"
$btnChromeExtAdd.Location = New-Object System.Drawing.Point(848, 63)
$btnChromeExtAdd.Size = New-Object System.Drawing.Size(76, 26)
$grpChromeQuick.Controls.Add($btnChromeExtAdd)

$btnChromeExtDel = New-Object System.Windows.Forms.Button
$btnChromeExtDel.Text = "Hapus"
$btnChromeExtDel.Font = $fontNormal
$btnChromeExtDel.BackColor = $colorDanger
$btnChromeExtDel.ForeColor = [System.Drawing.Color]::White
$btnChromeExtDel.FlatStyle = "Flat"
$btnChromeExtDel.Location = New-Object System.Drawing.Point(930, 63)
$btnChromeExtDel.Size = New-Object System.Drawing.Size(64, 26)
$grpChromeQuick.Controls.Add($btnChromeExtDel)

$lvChromeExtAllow = New-Object System.Windows.Forms.ListView
$lvChromeExtAllow.View = "Details"
$lvChromeExtAllow.FullRowSelect = $true
$lvChromeExtAllow.GridLines = $true
$lvChromeExtAllow.Font = $fontMono
$lvChromeExtAllow.Location = New-Object System.Drawing.Point(568, 94)
$lvChromeExtAllow.Size = New-Object System.Drawing.Size(426, 184)
$lvChromeExtAllow.Columns.Add("Extension ID Diizinkan", 398) | Out-Null
$grpChromeQuick.Controls.Add($lvChromeExtAllow)

$btnSaveChrome = New-Object System.Windows.Forms.Button
$btnSaveChrome.Text = "Simpan ke config.local.json"
$btnSaveChrome.BackColor = $colorSecondary
$btnSaveChrome.ForeColor = [System.Drawing.Color]::White
$btnSaveChrome.FlatStyle = "Flat"
$btnSaveChrome.Location = New-Object System.Drawing.Point(18, 288)
$btnSaveChrome.Size = New-Object System.Drawing.Size(210, 36)
$grpChromeQuick.Controls.Add($btnSaveChrome)

$btnApplyChrome = New-Object System.Windows.Forms.Button
$btnApplyChrome.Text = "Terapkan Browser Policy"
$btnApplyChrome.Font = $fontBold
$btnApplyChrome.BackColor = $colorPrimary
$btnApplyChrome.ForeColor = [System.Drawing.Color]::White
$btnApplyChrome.FlatStyle = "Flat"
$btnApplyChrome.Location = New-Object System.Drawing.Point(238, 288)
$btnApplyChrome.Size = New-Object System.Drawing.Size(215, 36)
$grpChromeQuick.Controls.Add($btnApplyChrome)

$btnRevertChrome = New-Object System.Windows.Forms.Button
$btnRevertChrome.Text = "Hapus Kebijakan Browser"
$btnRevertChrome.BackColor = $colorDanger
$btnRevertChrome.ForeColor = [System.Drawing.Color]::White
$btnRevertChrome.FlatStyle = "Flat"
$btnRevertChrome.Location = New-Object System.Drawing.Point(463, 288)
$btnRevertChrome.Size = New-Object System.Drawing.Size(200, 36)
$grpChromeQuick.Controls.Add($btnRevertChrome)

$btnPullChromeLive = New-Object System.Windows.Forms.Button
$btnPullChromeLive.Text = "Baca dari PC (Live)"
$btnPullChromeLive.BackColor = [System.Drawing.Color]::FromArgb(3, 105, 161)
$btnPullChromeLive.ForeColor = [System.Drawing.Color]::White
$btnPullChromeLive.FlatStyle = "Flat"
$btnPullChromeLive.Location = New-Object System.Drawing.Point(673, 288)
$btnPullChromeLive.Size = New-Object System.Drawing.Size(180, 36)
$grpChromeQuick.Controls.Add($btnPullChromeLive)

# ==============================================================================
# TAB 3: FIREWALL PRESET / CUSTOM IP & PORT + OPENSSH (DUAL JSON READ-WRITE)
# ==============================================================================
$grpCustomFw = New-Object System.Windows.Forms.GroupBox
$grpCustomFw.Text = "Aturan Firewall (Centang = Aktif | Review Tabel | Tambah / Edit via Jendela Form)"
$grpCustomFw.Font = $fontBold
$grpCustomFw.Location = New-Object System.Drawing.Point(14, 10)
$grpCustomFw.Size = New-Object System.Drawing.Size(1012, 232)
$tabNet.Controls.Add($grpCustomFw)

$lvFwRules = New-Object System.Windows.Forms.ListView
$lvFwRules.View = "Details"
$lvFwRules.CheckBoxes = $true
$lvFwRules.FullRowSelect = $true
$lvFwRules.GridLines = $true
$lvFwRules.Font = $fontNormal
$lvFwRules.Location = New-Object System.Drawing.Point(12, 22)
$lvFwRules.Size = New-Object System.Drawing.Size(988, 152)
$lvFwRules.Columns.Add("Aktif / Nama Aturan", 290) | Out-Null
$lvFwRules.Columns.Add("Arah", 85) | Out-Null
$lvFwRules.Columns.Add("Protokol", 85) | Out-Null
$lvFwRules.Columns.Add("Port", 105) | Out-Null
$lvFwRules.Columns.Add("IP / Subnet", 320) | Out-Null
$lvFwRules.Columns.Add("Aksi", 72) | Out-Null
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

$btnAddFwRule = New-Object System.Windows.Forms.Button
$btnAddFwRule.Text = "+ Tambah Aturan"
$btnAddFwRule.Font = $fontBold
$btnAddFwRule.BackColor = $colorPrimary
$btnAddFwRule.ForeColor = [System.Drawing.Color]::White
$btnAddFwRule.FlatStyle = "Flat"
$btnAddFwRule.Location = New-Object System.Drawing.Point(12, 184)
$btnAddFwRule.Size = New-Object System.Drawing.Size(142, 32)
$grpCustomFw.Controls.Add($btnAddFwRule)

$btnUpdateFwRule = New-Object System.Windows.Forms.Button
$btnUpdateFwRule.Text = "Edit Terpilih"
$btnUpdateFwRule.Font = $fontBold
$btnUpdateFwRule.BackColor = $colorWarning
$btnUpdateFwRule.ForeColor = [System.Drawing.Color]::White
$btnUpdateFwRule.FlatStyle = "Flat"
$btnUpdateFwRule.Location = New-Object System.Drawing.Point(162, 184)
$btnUpdateFwRule.Size = New-Object System.Drawing.Size(124, 32)
$grpCustomFw.Controls.Add($btnUpdateFwRule)

$btnDelFwRule = New-Object System.Windows.Forms.Button
$btnDelFwRule.Text = "Hapus Terpilih"
$btnDelFwRule.Font = $fontNormal
$btnDelFwRule.BackColor = $colorDanger
$btnDelFwRule.ForeColor = [System.Drawing.Color]::White
$btnDelFwRule.FlatStyle = "Flat"
$btnDelFwRule.Location = New-Object System.Drawing.Point(294, 184)
$btnDelFwRule.Size = New-Object System.Drawing.Size(124, 32)
$grpCustomFw.Controls.Add($btnDelFwRule)

$lblFwHint = New-Object System.Windows.Forms.Label
$lblFwHint.Text = "Tip: Centang = Aktif | Pilih baris lalu klik 'Edit Terpilih' untuk ubah Port / Daftar IP (1 per baris)."
$lblFwHint.Font = $fontNormal
$lblFwHint.ForeColor = [System.Drawing.Color]::DimGray
$lblFwHint.Location = New-Object System.Drawing.Point(428, 185)
$lblFwHint.Size = New-Object System.Drawing.Size(416, 32)
$grpCustomFw.Controls.Add($lblFwHint)

# GroupBox OpenSSH Editor (Tanpa input pisah koma: CheckedListBox Role Service + 1 IP per baris)
$grpSshEditor = New-Object System.Windows.Forms.GroupBox
$grpSshEditor.Text = "Pengaturan OpenSSH Server (Remote Service IT)"
$grpSshEditor.Font = $fontBold
$grpSshEditor.Location = New-Object System.Drawing.Point(14, 248)
$grpSshEditor.Size = New-Object System.Drawing.Size(1012, 174)
$tabNet.Controls.Add($grpSshEditor)

New-SmallLabel $grpSshEditor 14  22 70  "Port SSH:" | Out-Null
$txtSshPort = New-Object System.Windows.Forms.TextBox
$txtSshPort.Font = $fontNormal
$txtSshPort.Location = New-Object System.Drawing.Point(14, 40)
$txtSshPort.Size = New-Object System.Drawing.Size(70, 24)
$grpSshEditor.Controls.Add($txtSshPort)

$chkSshPwAuth = New-Object System.Windows.Forms.CheckBox
$chkSshPwAuth.Text = "Izinkan Login Password"
$chkSshPwAuth.UseMnemonic = $false
$chkSshPwAuth.Font = $fontNormal
$chkSshPwAuth.Location = New-Object System.Drawing.Point(94, 41)
$chkSshPwAuth.Size = New-Object System.Drawing.Size(170, 22)
$grpSshEditor.Controls.Add($chkSshPwAuth)

New-SmallLabel $grpSshEditor 14  70 250 "Akun Service Diizinkan SSH (Centang):" | Out-Null
$clbSshUsers = New-Object System.Windows.Forms.CheckedListBox
$clbSshUsers.CheckOnClick = $true
$clbSshUsers.Font = $fontNormal
$clbSshUsers.Location = New-Object System.Drawing.Point(14, 88)
$clbSshUsers.Size = New-Object System.Drawing.Size(248, 72)
$grpSshEditor.Controls.Add($clbSshUsers)

New-SmallLabel $grpSshEditor 276 22 238 "IP / Subnet Diizinkan (Tabel 1 Kolom):" | Out-Null
$cmbSshSrcInput = New-Object System.Windows.Forms.ComboBox
$cmbSshSrcInput.DropDownStyle = "DropDown"
$cmbSshSrcInput.Font = $fontNormal
$cmbSshSrcInput.Location = New-Object System.Drawing.Point(276, 40)
$cmbSshSrcInput.Size = New-Object System.Drawing.Size(164, 24)
$cmbSshSrcInput.Items.AddRange(@("LocalSubnet", "Any", "127.0.0.1", "192.168.1.0/24"))
$cmbSshSrcInput.Text = "192.168.1.10"
$grpSshEditor.Controls.Add($cmbSshSrcInput)

$btnSshSrcAdd = New-Object System.Windows.Forms.Button
$btnSshSrcAdd.Text = "+"
$btnSshSrcAdd.Font = $fontBold
$btnSshSrcAdd.BackColor = $colorPrimary
$btnSshSrcAdd.ForeColor = [System.Drawing.Color]::White
$btnSshSrcAdd.FlatStyle = "Flat"
$btnSshSrcAdd.Location = New-Object System.Drawing.Point(444, 39)
$btnSshSrcAdd.Size = New-Object System.Drawing.Size(32, 25)
$grpSshEditor.Controls.Add($btnSshSrcAdd)

$btnSshSrcDel = New-Object System.Windows.Forms.Button
$btnSshSrcDel.Text = "-"
$btnSshSrcDel.Font = $fontBold
$btnSshSrcDel.BackColor = $colorDanger
$btnSshSrcDel.ForeColor = [System.Drawing.Color]::White
$btnSshSrcDel.FlatStyle = "Flat"
$btnSshSrcDel.Location = New-Object System.Drawing.Point(480, 39)
$btnSshSrcDel.Size = New-Object System.Drawing.Size(34, 25)
$grpSshEditor.Controls.Add($btnSshSrcDel)

$lbSshSources = New-Object System.Windows.Forms.ListBox
$lbSshSources.Font = $fontMono
$lbSshSources.Location = New-Object System.Drawing.Point(276, 68)
$lbSshSources.Size = New-Object System.Drawing.Size(238, 92)
$grpSshEditor.Controls.Add($lbSshSources)

New-SmallLabel $grpSshEditor 528 22 468 "SSH Public Keys (1 key per baris, opsional):" | Out-Null
$txtSshKeys = New-Object System.Windows.Forms.TextBox
$txtSshKeys.Multiline = $true
$txtSshKeys.ScrollBars = "Vertical"
$txtSshKeys.Font = $fontMono
$txtSshKeys.Location = New-Object System.Drawing.Point(528, 40)
$txtSshKeys.Size = New-Object System.Drawing.Size(468, 120)
$grpSshEditor.Controls.Add($txtSshKeys)

$btnSaveNetLocal = New-Object System.Windows.Forms.Button
$btnSaveNetLocal.Text = "Simpan ke config.local.json"
$btnSaveNetLocal.Font = $fontNormal
$btnSaveNetLocal.BackColor = $colorSecondary
$btnSaveNetLocal.ForeColor = [System.Drawing.Color]::White
$btnSaveNetLocal.FlatStyle = "Flat"
$btnSaveNetLocal.Location = New-Object System.Drawing.Point(14, 434)
$btnSaveNetLocal.Size = New-Object System.Drawing.Size(215, 36)
$tabNet.Controls.Add($btnSaveNetLocal)

$btnApplyFwSsh = New-Object System.Windows.Forms.Button
$btnApplyFwSsh.Text = "Terapkan Firewall & SSH"
$btnApplyFwSsh.Font = $fontBold
$btnApplyFwSsh.BackColor = $colorPrimary
$btnApplyFwSsh.ForeColor = [System.Drawing.Color]::White
$btnApplyFwSsh.FlatStyle = "Flat"
$btnApplyFwSsh.Location = New-Object System.Drawing.Point(242, 434)
$btnApplyFwSsh.Size = New-Object System.Drawing.Size(220, 36)
$tabNet.Controls.Add($btnApplyFwSsh)

$btnDisableSsh = New-Object System.Windows.Forms.Button
$btnDisableSsh.Text = "Nonaktifkan OpenSSH"
$btnDisableSsh.Font = $fontNormal
$btnDisableSsh.BackColor = $colorDanger
$btnDisableSsh.ForeColor = [System.Drawing.Color]::White
$btnDisableSsh.FlatStyle = "Flat"
$btnDisableSsh.Location = New-Object System.Drawing.Point(476, 434)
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
$lvApps.Size = New-Object System.Drawing.Size(1012, 260)
$lvApps.Columns.Add("Nama Aplikasi", 230) | Out-Null
$lvApps.Columns.Add("Kategori", 115) | Out-Null
$lvApps.Columns.Add("Path Executable (.exe)", 510) | Out-Null
$lvApps.Columns.Add("Status di PC", 125) | Out-Null
$tabApps.Controls.Add($lvApps)

$grpAddApp = New-Object System.Windows.Forms.GroupBox
$grpAddApp.Text = "Tambah / Kelola Whitelist Aplikasi Tanpa Edit JSON Manual"
$grpAddApp.Font = $fontBold
$grpAddApp.Location = New-Object System.Drawing.Point(14, 280)
$grpAddApp.Size = New-Object System.Drawing.Size(1012, 142)
$tabApps.Controls.Add($grpAddApp)

New-SmallLabel $grpAddApp 12  22 200 "Nama Aplikasi:" | Out-Null
New-SmallLabel $grpAddApp 222 22 125 "Kategori:" | Out-Null
New-SmallLabel $grpAddApp 356 22 530 "Path File Executable (.exe):" | Out-Null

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
$txtAppPath.Size = New-Object System.Drawing.Size(542, 24)
$grpAddApp.Controls.Add($txtAppPath)

$btnBrowseApp = New-Object System.Windows.Forms.Button
$btnBrowseApp.Text = "Browse .exe"
$btnBrowseApp.Font = $fontNormal
$btnBrowseApp.BackColor = $colorSecondary
$btnBrowseApp.ForeColor = [System.Drawing.Color]::White
$btnBrowseApp.FlatStyle = "Flat"
$btnBrowseApp.Location = New-Object System.Drawing.Point(904, 39)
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
$btnAddApp.Location = New-Object System.Drawing.Point(692, 74)
$btnAddApp.Size = New-Object System.Drawing.Size(156, 30)
$grpAddApp.Controls.Add($btnAddApp)

$btnDelApp = New-Object System.Windows.Forms.Button
$btnDelApp.Text = "Hapus Terpilih"
$btnDelApp.Font = $fontNormal
$btnDelApp.BackColor = $colorDanger
$btnDelApp.ForeColor = [System.Drawing.Color]::White
$btnDelApp.FlatStyle = "Flat"
$btnDelApp.Location = New-Object System.Drawing.Point(856, 74)
$btnDelApp.Size = New-Object System.Drawing.Size(144, 30)
$grpAddApp.Controls.Add($btnDelApp)

$lblAppHint = New-Object System.Windows.Forms.Label
$lblAppHint.Text = "Aplikasi di daftar ini (termasuk Drive D:\ seperti Mindray) otomatis diizinkan di Operator RestrictRun, Defender CFA & Firewall. Aplikasi luar daftar ditolak."
$lblAppHint.Font = $fontNormal
$lblAppHint.ForeColor = [System.Drawing.Color]::DimGray
$lblAppHint.Location = New-Object System.Drawing.Point(12, 112)
$lblAppHint.Size = New-Object System.Drawing.Size(980, 20)
$grpAddApp.Controls.Add($lblAppHint)

$btnSaveAppsLocal = New-Object System.Windows.Forms.Button
$btnSaveAppsLocal.Text = "Simpan ke config.local.json"
$btnSaveAppsLocal.Font = $fontNormal
$btnSaveAppsLocal.BackColor = $colorSecondary
$btnSaveAppsLocal.ForeColor = [System.Drawing.Color]::White
$btnSaveAppsLocal.FlatStyle = "Flat"
$btnSaveAppsLocal.Location = New-Object System.Drawing.Point(14, 434)
$btnSaveAppsLocal.Size = New-Object System.Drawing.Size(195, 36)
$tabApps.Controls.Add($btnSaveAppsLocal)

$btnApplyWhitelistNow = New-Object System.Windows.Forms.Button
$btnApplyWhitelistNow.Text = "Terapkan Whitelist Sekarang"
$btnApplyWhitelistNow.Font = $fontBold
$btnApplyWhitelistNow.BackColor = $colorPrimary
$btnApplyWhitelistNow.ForeColor = [System.Drawing.Color]::White
$btnApplyWhitelistNow.FlatStyle = "Flat"
$btnApplyWhitelistNow.Location = New-Object System.Drawing.Point(218, 434)
$btnApplyWhitelistNow.Size = New-Object System.Drawing.Size(215, 36)
$tabApps.Controls.Add($btnApplyWhitelistNow)

$btnEditLocalConfig = New-Object System.Windows.Forms.Button
$btnEditLocalConfig.Text = "Buka config.local"
$btnEditLocalConfig.BackColor = $colorSecondary
$btnEditLocalConfig.ForeColor = [System.Drawing.Color]::White
$btnEditLocalConfig.FlatStyle = "Flat"
$btnEditLocalConfig.Location = New-Object System.Drawing.Point(442, 434)
$btnEditLocalConfig.Size = New-Object System.Drawing.Size(140, 36)
$tabApps.Controls.Add($btnEditLocalConfig)

$btnEditConfig = New-Object System.Windows.Forms.Button
$btnEditConfig.Text = "Buka config.json"
$btnEditConfig.BackColor = $colorSecondary
$btnEditConfig.ForeColor = [System.Drawing.Color]::White
$btnEditConfig.FlatStyle = "Flat"
$btnEditConfig.Location = New-Object System.Drawing.Point(590, 434)
$btnEditConfig.Size = New-Object System.Drawing.Size(140, 36)
$tabApps.Controls.Add($btnEditConfig)

$btnReloadConfig = New-Object System.Windows.Forms.Button
$btnReloadConfig.Text = "Muat Ulang"
$btnReloadConfig.BackColor = $colorSecondary
$btnReloadConfig.ForeColor = [System.Drawing.Color]::White
$btnReloadConfig.FlatStyle = "Flat"
$btnReloadConfig.Location = New-Object System.Drawing.Point(738, 434)
$btnReloadConfig.Size = New-Object System.Drawing.Size(140, 36)
$tabApps.Controls.Add($btnReloadConfig)

# ==============================================================================
# TAB BARU: MANAJEMEN USER LOKAL (DENGAN PAGAR PENGAMAN ANTI-LOCKOUT)
# ==============================================================================
$lvUsers = New-Object System.Windows.Forms.ListView
$lvUsers.View = "Details"
$lvUsers.FullRowSelect = $true
$lvUsers.GridLines = $true
$lvUsers.Font = $fontNormal
$lvUsers.Location = New-Object System.Drawing.Point(14, 12)
$lvUsers.Size = New-Object System.Drawing.Size(1012, 300)
$lvUsers.Columns.Add("Username", 170) | Out-Null
$lvUsers.Columns.Add("Nama Tampilan (Full Name)", 230) | Out-Null
$lvUsers.Columns.Add("Peran", 130) | Out-Null
$lvUsers.Columns.Add("Status", 100) | Out-Null
$lvUsers.Columns.Add("Keterangan", 350) | Out-Null
$tabUsers.Controls.Add($lvUsers)

$grpUserActions = New-Object System.Windows.Forms.GroupBox
$grpUserActions.Text = "Aksi Manajemen User Kantor (Role: Service / Operator - Akun Bawaan Windows Disembunyikan)"
$grpUserActions.Font = $fontBold
$grpUserActions.Location = New-Object System.Drawing.Point(14, 322)
$grpUserActions.Size = New-Object System.Drawing.Size(1012, 150)
$tabUsers.Controls.Add($grpUserActions)

$btnUserAdd = New-Object System.Windows.Forms.Button
$btnUserAdd.Text = "+ Tambah User Baru"
$btnUserAdd.Font = $fontBold
$btnUserAdd.BackColor = $colorPrimary
$btnUserAdd.ForeColor = [System.Drawing.Color]::White
$btnUserAdd.FlatStyle = "Flat"
$btnUserAdd.Location = New-Object System.Drawing.Point(16, 28)
$btnUserAdd.Size = New-Object System.Drawing.Size(195, 36)
$grpUserActions.Controls.Add($btnUserAdd)

$btnUserRename = New-Object System.Windows.Forms.Button
$btnUserRename.Text = "Ubah Nama / Rename"
$btnUserRename.Font = $fontNormal
$btnUserRename.BackColor = $colorSecondary
$btnUserRename.ForeColor = [System.Drawing.Color]::White
$btnUserRename.FlatStyle = "Flat"
$btnUserRename.Location = New-Object System.Drawing.Point(224, 28)
$btnUserRename.Size = New-Object System.Drawing.Size(195, 36)
$grpUserActions.Controls.Add($btnUserRename)

$btnUserRole = New-Object System.Windows.Forms.Button
$btnUserRole.Text = "Ganti Role (Service/Op)"
$btnUserRole.Font = $fontNormal
$btnUserRole.BackColor = $colorWarning
$btnUserRole.ForeColor = [System.Drawing.Color]::White
$btnUserRole.FlatStyle = "Flat"
$btnUserRole.Location = New-Object System.Drawing.Point(432, 28)
$btnUserRole.Size = New-Object System.Drawing.Size(195, 36)
$grpUserActions.Controls.Add($btnUserRole)

$btnUserResetPw = New-Object System.Windows.Forms.Button
$btnUserResetPw.Text = "Reset Password"
$btnUserResetPw.Font = $fontNormal
$btnUserResetPw.BackColor = [System.Drawing.Color]::FromArgb(3, 105, 161)
$btnUserResetPw.ForeColor = [System.Drawing.Color]::White
$btnUserResetPw.FlatStyle = "Flat"
$btnUserResetPw.Location = New-Object System.Drawing.Point(640, 28)
$btnUserResetPw.Size = New-Object System.Drawing.Size(198, 36)
$grpUserActions.Controls.Add($btnUserResetPw)

$btnUserToggle = New-Object System.Windows.Forms.Button
$btnUserToggle.Text = "Aktif / Nonaktifkan"
$btnUserToggle.Font = $fontNormal
$btnUserToggle.BackColor = $colorSecondary
$btnUserToggle.ForeColor = [System.Drawing.Color]::White
$btnUserToggle.FlatStyle = "Flat"
$btnUserToggle.Location = New-Object System.Drawing.Point(16, 76)
$btnUserToggle.Size = New-Object System.Drawing.Size(195, 36)
$grpUserActions.Controls.Add($btnUserToggle)

$btnUserDelete = New-Object System.Windows.Forms.Button
$btnUserDelete.Text = "Hapus User Terpilih"
$btnUserDelete.Font = $fontNormal
$btnUserDelete.BackColor = $colorDanger
$btnUserDelete.ForeColor = [System.Drawing.Color]::White
$btnUserDelete.FlatStyle = "Flat"
$btnUserDelete.Location = New-Object System.Drawing.Point(224, 76)
$btnUserDelete.Size = New-Object System.Drawing.Size(195, 36)
$grpUserActions.Controls.Add($btnUserDelete)

$btnUserRefresh = New-Object System.Windows.Forms.Button
$btnUserRefresh.Text = "Refresh Daftar User"
$btnUserRefresh.Font = $fontNormal
$btnUserRefresh.BackColor = $colorSecondary
$btnUserRefresh.ForeColor = [System.Drawing.Color]::White
$btnUserRefresh.FlatStyle = "Flat"
$btnUserRefresh.Location = New-Object System.Drawing.Point(640, 76)
$btnUserRefresh.Size = New-Object System.Drawing.Size(198, 36)
$grpUserActions.Controls.Add($btnUserRefresh)

$lblUserHint = New-Object System.Windows.Forms.Label
$lblUserHint.Text = "Catatan: Password tidak pernah disimpan di file config/log. Aktivitas user tercatat di logs\user_mgmt_*.log."
$lblUserHint.Font = $fontNormal
$lblUserHint.ForeColor = [System.Drawing.Color]::DimGray
$lblUserHint.Location = New-Object System.Drawing.Point(16, 120)
$lblUserHint.Size = New-Object System.Drawing.Size(820, 20)
$grpUserActions.Controls.Add($lblUserHint)

# ==============================================================================
# TAB OPTIMASI & UTILITY (HEMAT RAM - AUTO LIVE SCAN SAAT TAB DIBUKA)
# ==============================================================================
$lblUtilLiveBanner = New-Object System.Windows.Forms.Label
$lblUtilLiveBanner.Text = "Live Scan Otomatis: Memuat kondisi optimasi PC saat ini..."
$lblUtilLiveBanner.Font = $fontBold
$lblUtilLiveBanner.ForeColor = [System.Drawing.Color]::FromArgb(15, 118, 110)
$lblUtilLiveBanner.Location = New-Object System.Drawing.Point(16, 14)
$lblUtilLiveBanner.Size = New-Object System.Drawing.Size(1008, 22)
$tabUtility.Controls.Add($lblUtilLiveBanner)

$grpUtilTweaks = New-Object System.Windows.Forms.GroupBox
$grpUtilTweaks.Text = "Optimasi Performa & Hemat RAM Windows 10/11 (Centang = Matikan Fitur Berat | Hapus Centang = Default Windows)"
$grpUtilTweaks.Font = $fontBold
$grpUtilTweaks.Location = New-Object System.Drawing.Point(14, 42)
$grpUtilTweaks.Size = New-Object System.Drawing.Size(1012, 294)
$tabUtility.Controls.Add($grpUtilTweaks)

function New-UtilCheckbox {
    param([int]$Y, [string]$Text)
    $cb = New-Object System.Windows.Forms.CheckBox
    $cb.Text = $Text
    $cb.UseMnemonic = $false
    $cb.Font = $fontNormal
    $cb.Location = New-Object System.Drawing.Point(20, $Y)
    $cb.Size = New-Object System.Drawing.Size(968, 26)
    $grpUtilTweaks.Controls.Add($cb)
    return $cb
}

$chkUtilAnim    = New-UtilCheckbox -Y 26  -Text "1. Matikan Animasi Jendela (Minimize/Maximize & Taskbar; font tetap halus untuk Accurate/Office)"
$chkUtilSearch  = New-UtilCheckbox -Y 62  -Text "2. Sembunyikan Kotak Pencarian di Taskbar (Start Menu tetap bisa cari aplikasi)"
$chkUtilNews    = New-UtilCheckbox -Y 98  -Text "3. Matikan News & Interests (Win 10) / Widgets (Win 11) - Hemat RAM ~150-300 MB"
$chkUtilBing    = New-UtilCheckbox -Y 134 -Text "4. Matikan Pencarian Web / Bing di Start Menu (Pencarian lokal lebih cepat)"
$chkUtilTips    = New-UtilCheckbox -Y 170 -Text "5. Matikan Tips, Saran Aplikasi & Iklan Windows (Start Menu, Settings & Pop-up)"
$chkUtilGame    = New-UtilCheckbox -Y 206 -Text "6. Matikan Xbox Game Bar & Game DVR (Hapus perekam layar game bawaan)"
$chkUtilPrinter = New-UtilCheckbox -Y 242 -Text "7. Optimasi Printer Jaringan (Matikan 'SNMP Status Enabled' & 'Enable Bidirectional Support')"

$chkUtilRestartExp = New-Object System.Windows.Forms.CheckBox
$chkUtilRestartExp.Text = "Restart Windows Explorer otomatis setelah diterapkan (perubahan Taskbar & Animasi langsung terlihat)"
$chkUtilRestartExp.UseMnemonic = $false
$chkUtilRestartExp.Font = $fontBold
$chkUtilRestartExp.ForeColor = [System.Drawing.Color]::FromArgb(3, 105, 161)
$chkUtilRestartExp.Checked = $true
$chkUtilRestartExp.Location = New-Object System.Drawing.Point(18, 350)
$chkUtilRestartExp.Size = New-Object System.Drawing.Size(980, 24)
$tabUtility.Controls.Add($chkUtilRestartExp)

$btnUtilApply = New-Object System.Windows.Forms.Button
$btnUtilApply.Text = "Terapkan Optimasi"
$btnUtilApply.Font = $fontBold
$btnUtilApply.BackColor = $colorPrimary
$btnUtilApply.ForeColor = [System.Drawing.Color]::White
$btnUtilApply.FlatStyle = "Flat"
$btnUtilApply.Location = New-Object System.Drawing.Point(14, 386)
$btnUtilApply.Size = New-Object System.Drawing.Size(210, 38)
$tabUtility.Controls.Add($btnUtilApply)

$btnUtilCheckAll = New-Object System.Windows.Forms.Button
$btnUtilCheckAll.Text = "Centang Semua (Hemat RAM)"
$btnUtilCheckAll.Font = $fontNormal
$btnUtilCheckAll.BackColor = [System.Drawing.Color]::FromArgb(3, 105, 161)
$btnUtilCheckAll.ForeColor = [System.Drawing.Color]::White
$btnUtilCheckAll.FlatStyle = "Flat"
$btnUtilCheckAll.Location = New-Object System.Drawing.Point(236, 386)
$btnUtilCheckAll.Size = New-Object System.Drawing.Size(220, 38)
$tabUtility.Controls.Add($btnUtilCheckAll)

$btnUtilUncheckAll = New-Object System.Windows.Forms.Button
$btnUtilUncheckAll.Text = "Hapus Semua Centang (Default)"
$btnUtilUncheckAll.Font = $fontNormal
$btnUtilUncheckAll.BackColor = $colorSecondary
$btnUtilUncheckAll.ForeColor = [System.Drawing.Color]::White
$btnUtilUncheckAll.FlatStyle = "Flat"
$btnUtilUncheckAll.Location = New-Object System.Drawing.Point(468, 386)
$btnUtilUncheckAll.Size = New-Object System.Drawing.Size(230, 38)
$tabUtility.Controls.Add($btnUtilUncheckAll)

$lblUtilHint = New-Object System.Windows.Forms.Label
$lblUtilHint.Text = "Aman & Reversibel: Murni Registry resmi Windows (tidak menghapus fitur OS). Otomatis berlaku untuk akun Service & seluruh akun Operator, dilengkapi Backup Snapshot."
$lblUtilHint.Font = $fontNormal
$lblUtilHint.ForeColor = [System.Drawing.Color]::DimGray
$lblUtilHint.Location = New-Object System.Drawing.Point(16, 434)
$lblUtilHint.Size = New-Object System.Drawing.Size(1004, 24)
$tabUtility.Controls.Add($lblUtilHint)

# ==============================================================================
# TAB BARU: BACKUP & ROLLBACK (UTAMA: EXACT SNAPSHOT | CADANGAN: RESET DEFAULT)
# ==============================================================================
$grpSnapPrimary = New-Object System.Windows.Forms.GroupBox
$grpSnapPrimary.Text = "Opsi Utama (Disarankan): Pulihkan ke Kondisi Sebelumnya (Exact Restore Snapshot)"
$grpSnapPrimary.Font = $fontBold
$grpSnapPrimary.Location = New-Object System.Drawing.Point(14, 14)
$grpSnapPrimary.Size = New-Object System.Drawing.Size(1012, 264)
$tabRestore.Controls.Add($grpSnapPrimary)

$lblSnapIntro = New-Object System.Windows.Forms.Label
$lblSnapIntro.Text = "Setiap kali Anda menerapkan perubahan, toolkit otomatis membuat backup lengkap (Registry .reg, Windows Firewall .wfw, sshd_config, dan state Defender/ExecutionPolicy) di folder backups\. Pilih snapshot di bawah untuk memulihkan PC persis seperti sebelumnya:"
$lblSnapIntro.Font = $fontNormal
$lblSnapIntro.Location = New-Object System.Drawing.Point(18, 28)
$lblSnapIntro.Size = New-Object System.Drawing.Size(968, 40)
$grpSnapPrimary.Controls.Add($lblSnapIntro)

$lblPickSnap = New-Object System.Windows.Forms.Label
$lblPickSnap.Text = "Pilih Backup Snapshot (terbaru otomatis dipilih):"
$lblPickSnap.Font = $fontBold
$lblPickSnap.Location = New-Object System.Drawing.Point(18, 76)
$lblPickSnap.Size = New-Object System.Drawing.Size(400, 20)
$grpSnapPrimary.Controls.Add($lblPickSnap)

$cmbSnapshots = New-Object System.Windows.Forms.ComboBox
$cmbSnapshots.DropDownStyle = "DropDownList"
$cmbSnapshots.Font = $fontMono
$cmbSnapshots.Location = New-Object System.Drawing.Point(18, 100)
$cmbSnapshots.Size = New-Object System.Drawing.Size(844, 26)
$grpSnapPrimary.Controls.Add($cmbSnapshots)

$btnRefreshSnaps = New-Object System.Windows.Forms.Button
$btnRefreshSnaps.Text = "Refresh List"
$btnRefreshSnaps.Font = $fontNormal
$btnRefreshSnaps.BackColor = $colorSecondary
$btnRefreshSnaps.ForeColor = [System.Drawing.Color]::White
$btnRefreshSnaps.FlatStyle = "Flat"
$btnRefreshSnaps.Location = New-Object System.Drawing.Point(872, 98)
$btnRefreshSnaps.Size = New-Object System.Drawing.Size(122, 28)
$grpSnapPrimary.Controls.Add($btnRefreshSnaps)

$lblSnapInfo = New-Object System.Windows.Forms.Label
$lblSnapInfo.Text = "Info snapshot akan muncul di sini."
$lblSnapInfo.Font = $fontNormal
$lblSnapInfo.ForeColor = [System.Drawing.Color]::DimGray
$lblSnapInfo.Location = New-Object System.Drawing.Point(18, 138)
$lblSnapInfo.Size = New-Object System.Drawing.Size(968, 38)
$grpSnapPrimary.Controls.Add($lblSnapInfo)

$btnRestoreSnapshot = New-Object System.Windows.Forms.Button
$btnRestoreSnapshot.Text = "Pulihkan ke Snapshot Terpilih"
$btnRestoreSnapshot.Font = $fontBold
$btnRestoreSnapshot.BackColor = $colorPrimary
$btnRestoreSnapshot.ForeColor = [System.Drawing.Color]::White
$btnRestoreSnapshot.FlatStyle = "Flat"
$btnRestoreSnapshot.Location = New-Object System.Drawing.Point(18, 192)
$btnRestoreSnapshot.Size = New-Object System.Drawing.Size(270, 44)
$grpSnapPrimary.Controls.Add($btnRestoreSnapshot)

$btnCreateSnapNow = New-Object System.Windows.Forms.Button
$btnCreateSnapNow.Text = "Buat Backup Snapshot Manual"
$btnCreateSnapNow.Font = $fontNormal
$btnCreateSnapNow.BackColor = [System.Drawing.Color]::FromArgb(3, 105, 161)
$btnCreateSnapNow.ForeColor = [System.Drawing.Color]::White
$btnCreateSnapNow.FlatStyle = "Flat"
$btnCreateSnapNow.Location = New-Object System.Drawing.Point(304, 192)
$btnCreateSnapNow.Size = New-Object System.Drawing.Size(250, 44)
$grpSnapPrimary.Controls.Add($btnCreateSnapNow)

$btnOpenBackupsDir = New-Object System.Windows.Forms.Button
$btnOpenBackupsDir.Text = "Buka Folder Backups"
$btnOpenBackupsDir.Font = $fontNormal
$btnOpenBackupsDir.BackColor = $colorSecondary
$btnOpenBackupsDir.ForeColor = [System.Drawing.Color]::White
$btnOpenBackupsDir.FlatStyle = "Flat"
$btnOpenBackupsDir.Location = New-Object System.Drawing.Point(570, 192)
$btnOpenBackupsDir.Size = New-Object System.Drawing.Size(268, 44)
$grpSnapPrimary.Controls.Add($btnOpenBackupsDir)

$grpResetFactory = New-Object System.Windows.Forms.GroupBox
$grpResetFactory.Text = "Opsi Cadangan / Darurat: Reset Total ke Default Standar Windows"
$grpResetFactory.Font = $fontBold
$grpResetFactory.Location = New-Object System.Drawing.Point(14, 290)
$grpResetFactory.Size = New-Object System.Drawing.Size(1012, 166)
$tabRestore.Controls.Add($grpResetFactory)

$lblResetDesc = New-Object System.Windows.Forms.Label
$lblResetDesc.Text = "Gunakan opsi ini HANYA jika folder backups\ kosong atau Anda ingin menyapu bersih seluruh kebijakan keamanan (USB, Chrome/Edge, OpenSSH, WSH, SRP, UAC, Office Macro, Defender CFA, Firewall grup WinClientHardening) ke pengaturan default standar Windows. Akun Service & Operator TIDAK dihapus otomatis."
$lblResetDesc.Font = $fontNormal
$lblResetDesc.ForeColor = [System.Drawing.Color]::FromArgb(127, 29, 29)
$lblResetDesc.Location = New-Object System.Drawing.Point(18, 28)
$lblResetDesc.Size = New-Object System.Drawing.Size(968, 52)
$grpResetFactory.Controls.Add($lblResetDesc)

$btnRollback = New-Object System.Windows.Forms.Button
$btnRollback.Text = "Reset Total ke Default Windows"
$btnRollback.Font = $fontBold
$btnRollback.BackColor = $colorDanger
$btnRollback.ForeColor = [System.Drawing.Color]::White
$btnRollback.FlatStyle = "Flat"
$btnRollback.Location = New-Object System.Drawing.Point(18, 94)
$btnRollback.Size = New-Object System.Drawing.Size(270, 42)
$grpResetFactory.Controls.Add($btnRollback)

# ==============================================================================
# TAB LOG EKSEKUSI REAL-TIME (FIXED-WIDTH / MONOSPACE RATA KOLOM)
# ==============================================================================
$rtbLog = New-Object System.Windows.Forms.RichTextBox
$rtbLog.ReadOnly = $true
$rtbLog.WordWrap = $false
$rtbLog.ScrollBars = "Both"
$rtbLog.BackColor = $colorLogBg
$rtbLog.ForeColor = [System.Drawing.Color]::FromArgb(226, 232, 240)
$rtbLog.Font = $fontMono
$rtbLog.Location = New-Object System.Drawing.Point(14, 12)
$rtbLog.Size = New-Object System.Drawing.Size(1012, 412)
$tabLogs.Controls.Add($rtbLog)

$btnClearLog = New-Object System.Windows.Forms.Button
$btnClearLog.Text = "Bersihkan Tampilan Log"
$btnClearLog.BackColor = $colorSecondary
$btnClearLog.ForeColor = [System.Drawing.Color]::White
$btnClearLog.FlatStyle = "Flat"
$btnClearLog.Location = New-Object System.Drawing.Point(14, 434)
$btnClearLog.Size = New-Object System.Drawing.Size(200, 36)
$tabLogs.Controls.Add($btnClearLog)

$btnOpenLogFolder2 = New-Object System.Windows.Forms.Button
$btnOpenLogFolder2.Text = "Buka Folder Logs"
$btnOpenLogFolder2.BackColor = $colorPrimary
$btnOpenLogFolder2.ForeColor = [System.Drawing.Color]::White
$btnOpenLogFolder2.FlatStyle = "Flat"
$btnOpenLogFolder2.Location = New-Object System.Drawing.Point(228, 434)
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

function Set-SingleColListView {
    param(
        $ListViewCtrl,
        [string[]]$Values
    )
    $ListViewCtrl.Items.Clear()
    $seen = @{}
    foreach ($v in @($Values)) {
        if ([string]::IsNullOrWhiteSpace([string]$v)) { continue }
        $clean = ([string]$v).Trim()
        $low = $clean.ToLower()
        if (-not $seen.ContainsKey($low)) {
            $seen[$low] = $true
            $ListViewCtrl.Items.Add((New-Object System.Windows.Forms.ListViewItem($clean))) | Out-Null
        }
    }
}

function Get-SingleColListViewValues {
    param($ListViewCtrl)
    $out = @()
    foreach ($it in $ListViewCtrl.Items) {
        $t = $it.Text.Trim()
        if ($t -ne "") { $out += $t }
    }
    return $out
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
        Sync-UsbCheckboxesFromMode -Mode $script:Config.usb_storage.mode
    }
    if ($null -ne $script:Config.usb_storage -and $null -ne $script:Config.usb_storage.block_wpd_mobile_mtp) {
        $chkUsbBlockMtp.Checked = [bool]$script:Config.usb_storage.block_wpd_mobile_mtp
    }

    # Isi tabel 1 kolom URL Allowlist & Extension Allowlist Browser (Strict Whitelist-Only)
    if ($null -ne $script:Config.chrome_policy.url_allowlist) {
        Set-SingleColListView -ListViewCtrl $lvChromeAllow -Values @($script:Config.chrome_policy.url_allowlist)
    }
    if ($null -ne $script:Config.chrome_policy.extension_allowlist) {
        Set-SingleColListView -ListViewCtrl $lvChromeExtAllow -Values @($script:Config.chrome_policy.extension_allowlist)
    }

    # Isi ListView Firewall Rules (dengan Checkbox Aktif/Nonaktif per preset)
    $lvFwRules.Items.Clear()
    if ($null -ne $script:Config.firewall -and $null -ne $script:Config.firewall.custom_rules) {
        foreach ($cr in @($script:Config.firewall.custom_rules)) {
            if ($null -eq $cr) { continue }
            $it = New-Object System.Windows.Forms.ListViewItem([string]$cr.name)
            $it.Checked = if ($null -ne $cr.enabled) { [bool]$cr.enabled } else { $true }
            $it.SubItems.Add([string]$cr.direction) | Out-Null
            $it.SubItems.Add([string]$cr.protocol) | Out-Null
            $it.SubItems.Add([string]$cr.port) | Out-Null
            $it.SubItems.Add([string]$cr.remote_ip) | Out-Null
            $it.SubItems.Add([string]$cr.action) | Out-Null
            if ([string]$cr.action -ieq "Block") {
                $it.ForeColor = [System.Drawing.Color]::DarkRed
            } elseif (-not $it.Checked) {
                $it.ForeColor = [System.Drawing.Color]::DimGray
            }
            $lvFwRules.Items.Add($it) | Out-Null
        }
    }

    # Isi editor OpenSSH Server (CheckedListBox khusus Role Service + Tabel List IP 1 kolom)
    $lbSshSources.Items.Clear()
    if ($null -ne $script:Config.openssh_server) {
        $sshCfg = $script:Config.openssh_server
        $txtSshPort.Text = if ($null -ne $sshCfg.port) { [string]$sshCfg.port } else { "22" }
        $srcArr = if ($null -ne $sshCfg.allowed_sources) { @($sshCfg.allowed_sources) } else { @("LocalSubnet") }
        foreach ($srcIp in $srcArr) {
            if (-not [string]::IsNullOrWhiteSpace([string]$srcIp)) {
                [void]$lbSshSources.Items.Add(([string]$srcIp).Trim())
            }
        }
        $chkSshPwAuth.Checked = if ($null -ne $sshCfg.allow_password_auth) { [bool]$sshCfg.allow_password_auth } else { $true }
        $txtSshKeys.Text = if ($null -ne $sshCfg.authorized_public_keys) { (@($sshCfg.authorized_public_keys) -join "`r`n") } else { "" }
    }
    if ($lbSshSources.Items.Count -eq 0) { [void]$lbSshSources.Items.Add("LocalSubnet") }
    Populate-SshAllowedUsersList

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

    # 2. USB Storage (Update status dashboard + badge di Tab USB & Chrome)
    $usbSt = Get-UsbStorageStatus
    $lblStatUsb.Text = $usbSt.Mode
    if ($usbSt.Mode -eq "Disable") {
        $lblStatUsb.Text = "Diblokir (Disable)"
        $lblStatUsb.ForeColor = [System.Drawing.Color]::DarkGreen
        $lblUsbLiveBadge.Text = "STATUS PC: DIBLOKIR TOTAL"
        $lblUsbLiveBadge.ForeColor = [System.Drawing.Color]::DarkGreen
    } elseif ($usbSt.Mode -eq "ReadOnly") {
        $lblStatUsb.Text = "Hanya Baca (ReadOnly)"
        $lblStatUsb.ForeColor = [System.Drawing.Color]::DarkGoldenrod
        $lblUsbLiveBadge.Text = "STATUS PC: HANYA BACA (READ-ONLY)"
        $lblUsbLiveBadge.ForeColor = [System.Drawing.Color]::DarkGoldenrod
    } else {
        $lblStatUsb.Text = "Aktif (Enable)"
        $lblStatUsb.ForeColor = [System.Drawing.Color]::DarkOrange
        $lblUsbLiveBadge.Text = "STATUS PC: DIIZINKAN PENUH"
        $lblUsbLiveBadge.ForeColor = [System.Drawing.Color]::DarkOrange
    }

    # 3. Chrome & Edge Policy (v2.2.3: Per-Role Operator, Service Bebas)
    $chrSt = Get-ChromePolicyStatus
    if ($chrSt.IsConfigured) {
        if ($chrSt.Scope -eq "OperatorOnly") {
            $lblStatChrome.Text = "Khusus Op ($($chrSt.AllowlistCount) Allow)"
            $lblStatChrome.ForeColor = [System.Drawing.Color]::DarkGreen
        } elseif ($chrSt.Scope -eq "GlobalHKLM" -or $chrSt.Scope -eq "MixedLegacy") {
            $lblStatChrome.Text = "HKLM Lama! (Terapkan)"
            $lblStatChrome.ForeColor = [System.Drawing.Color]::DarkGoldenrod
        } else {
            $edgeTag = if ($chrSt.EdgeConfigured) { "+Edge" } else { "" }
            $lblStatChrome.Text = "Aktif$edgeTag ($($chrSt.AllowlistCount) Allow)"
            $lblStatChrome.ForeColor = [System.Drawing.Color]::DarkGreen
        }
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

    # 6. Akun Kantor (Role-Based: hitung akun aktif Role Service & Operator)
    $allOfficeUsers = @(Get-LocalUsersDetailed -ExcludeBuiltIn)
    $svcCount = @($allOfficeUsers | Where-Object { $_.IsAdmin -and $_.Enabled }).Count
    $opCount  = @($allOfficeUsers | Where-Object { (-not $_.IsAdmin) -and $_.Enabled }).Count

    if ($svcCount -ge 1 -and $opCount -ge 1) {
        $lblStatOperator.Text = "$svcCount Service, $opCount Operator"
        $lblStatOperator.ForeColor = [System.Drawing.Color]::DarkGreen
    } elseif ($svcCount -ge 1) {
        $lblStatOperator.Text = "$svcCount Service (0 Operator)"
        $lblStatOperator.ForeColor = [System.Drawing.Color]::DarkGoldenrod
    } else {
        $lblStatOperator.Text = "Cek Manajemen User"
        $lblStatOperator.ForeColor = [System.Drawing.Color]::DarkOrange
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
# DIALOG INPUT PASSWORD AMAN UNTUK PEMBUATAN AKUN BARU (Service / Operator)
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
    $lblIntro.Text = "Password TIDAK disimpan di config.json/Git demi keamanan.`r`nMasukkan password untuk akun baru di bawah ini:"
    $lblIntro.Location = New-Object System.Drawing.Point(16, $curY)
    $lblIntro.Size = New-Object System.Drawing.Size(420, 36)
    $dlg.Controls.Add($lblIntro)
    $curY += 46

    $txtAdm1 = $null; $txtAdm2 = $null
    if ($NeedAdmin) {
        $lblA = New-Object System.Windows.Forms.Label
        $lblA.Text = "Password '$AdminUsername' (Role Service / IT):"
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
        $lblO.Text = "Password '$OperatorUsername' (Role Operator):"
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

function Populate-SshAllowedUsersList {
    $clbSshUsers.Items.Clear()

    $configured = @()
    if ($null -ne $script:Config.openssh_server -and $null -ne $script:Config.openssh_server.allowed_users) {
        $configured = @($script:Config.openssh_server.allowed_users | ForEach-Object { [string]$_ } | Where-Object { $_.Trim() -ne "" })
    }
    if ($configured.Count -eq 0) { $configured = @("Service") }

    # Opsi A (Paling Aman): Hanya tampilkan akun ber-Role Service (plus default Service jika masih Draft)
    $candidates = New-Object System.Collections.ArrayList
    $seen = @{}
    $addCand = {
        param([string]$uName)
        if ([string]::IsNullOrWhiteSpace($uName)) { return }
        $low = $uName.Trim().ToLower()
        if (-not $seen.ContainsKey($low)) {
            $seen[$low] = $true
            [void]$candidates.Add($uName.Trim())
        }
    }

    if ($null -ne $script:Config.admin_account -and $null -ne $script:Config.admin_account.username) {
        & $addCand ([string]$script:Config.admin_account.username)
    }
    foreach ($u in (Get-LocalUsersDetailed -ExcludeBuiltIn)) {
        if ($u.IsAdmin) {
            & $addCand $u.Name
        }
    }
    foreach ($cu in $configured) {
        & $addCand $cu
    }

    foreach ($name in $candidates) {
        $isChecked = $false
        foreach ($cu in $configured) {
            if ($cu -ieq $name) { $isChecked = $true; break }
        }
        [void]$clbSshUsers.Items.Add($name, $isChecked)
    }
}

function Populate-UsersListView {
    $lvUsers.Items.Clear()
    # Akun bawaan sistem Windows (Administrator, Guest, DefaultAccount, WDAGUtilityAccount) disembunyikan permanen
    $users = Get-LocalUsersDetailed -ExcludeBuiltIn
    foreach ($u in $users) {
        $it = New-Object System.Windows.Forms.ListViewItem($u.Name)
        $it.SubItems.Add($u.FullName) | Out-Null
        $it.SubItems.Add($u.Role) | Out-Null
        $it.SubItems.Add($u.StatusLabel) | Out-Null
        $it.SubItems.Add($u.Notes) | Out-Null
        $it.Tag = $u
        if ($u.IsCurrentUser) {
            $it.ForeColor = [System.Drawing.Color]::DarkBlue
        } elseif ($u.IsAdmin) {
            $it.ForeColor = [System.Drawing.Color]::DarkRed
        } elseif (-not $u.Enabled) {
            $it.ForeColor = [System.Drawing.Color]::Gray
        } else {
            $it.ForeColor = [System.Drawing.Color]::DarkGreen
        }
        $lvUsers.Items.Add($it) | Out-Null
    }
    $btnUserToggle.Text = "Aktif / Nonaktifkan"
}

function Refresh-SnapshotsDropdown {
    $cmbSnapshots.Items.Clear()
    $script:Snapshots = @(Get-AvailableBackupSnapshots)
    if ($script:Snapshots.Count -eq 0) {
        $cmbSnapshots.Items.Add("(Belum ada snapshot backup di folder backups\)") | Out-Null
        $cmbSnapshots.SelectedIndex = 0
        $lblSnapInfo.Text = "Belum ada backup snapshot. Backup otomatis dibuat saat Anda klik 'Terapkan Perubahan' atau klik 'Buat Backup Snapshot Manual'."
        $btnRestoreSnapshot.Enabled = $false
    } else {
        foreach ($s in $script:Snapshots) {
            $cmbSnapshots.Items.Add($s.DisplayLabel) | Out-Null
        }
        $cmbSnapshots.SelectedIndex = 0
        $s0 = $script:Snapshots[0]
        $lblSnapInfo.Text = ("Folder: {0}`r`nPC: {1} | Dibuat oleh: {2} | File Registry: {3} | Backup Firewall .wfw: {4}" -f `
            $s0.BackupPath, $s0.ComputerName, $s0.CreatedBy, $s0.RegCount, $(if ($s0.HasFirewall) { "Ada" } else { "Tidak" }))
        $btnRestoreSnapshot.Enabled = $true
    }
}

function Sync-UsbCheckboxesFromMode {
    param([string]$Mode)
    if ($Mode -eq "Disable") {
        $chkUsbBlock.Checked     = $true
        $chkUsbReadOnly.Enabled  = $true
        $chkUsbReadOnly.Checked  = $false
    } elseif ($Mode -eq "ReadOnly") {
        $chkUsbBlock.Checked     = $true
        $chkUsbReadOnly.Enabled  = $true
        $chkUsbReadOnly.Checked  = $true
    } else {
        $chkUsbBlock.Checked     = $false
        $chkUsbReadOnly.Checked  = $false
        $chkUsbReadOnly.Enabled  = $false
    }
}

function Get-UsbModeFromCheckboxes {
    if (-not $chkUsbBlock.Checked) { return "Enable" }
    if ($chkUsbReadOnly.Checked)   { return "ReadOnly" }
    return "Disable"
}

function Sync-UtilityTabFromLiveState {
    $u = Get-UtilityTweakLiveState
    $chkUtilAnim.Checked    = $u.DisableAnimations
    $chkUtilSearch.Checked  = $u.HideTaskbarSearch
    $chkUtilNews.Checked    = $u.DisableNewsWidgets
    $chkUtilBing.Checked    = $u.DisableBingSearch
    $chkUtilTips.Checked    = $u.DisableTipsAds
    $chkUtilGame.Checked    = $u.DisableGameBarDvr
    $chkUtilPrinter.Checked = $u.OptimizeNetworkPrinters

    $tagAnim = if ($u.DisableAnimations)  { "Aktif di PC" } else { "Default Windows" }
    $tagSrch = if ($u.HideTaskbarSearch)  { "Aktif di PC" } else { "Default Windows" }
    $tagNews = if ($u.DisableNewsWidgets) { "Aktif di PC" } else { "Default Windows" }
    $tagBing = if ($u.DisableBingSearch)  { "Aktif di PC" } else { "Default Windows" }
    $tagTips = if ($u.DisableTipsAds)     { "Aktif di PC" } else { "Default Windows" }
    $tagGame = if ($u.DisableGameBarDvr)  { "Aktif di PC" } else { "Default Windows" }
    $tagPrnt = if ($null -ne $u.PrinterDetail -and $u.PrinterDetail -ne "") { $u.PrinterDetail } else { "Default Windows" }

    $chkUtilAnim.Text    = "1. Matikan Animasi Jendela (Minimize/Maximize & Taskbar; font tetap halus)  [$tagAnim]"
    $chkUtilSearch.Text  = "2. Sembunyikan Kotak Pencarian di Taskbar (Start Menu tetap bisa cari)  [$tagSrch]"
    $chkUtilNews.Text    = "3. Matikan News & Interests (Win 10) / Widgets (Win 11) - Hemat RAM  [$tagNews]"
    $chkUtilBing.Text    = "4. Matikan Pencarian Web / Bing di Start Menu (Pencarian lokal cepat)  [$tagBing]"
    $chkUtilTips.Text    = "5. Matikan Tips, Saran Aplikasi & Iklan Windows (Start / Settings)  [$tagTips]"
    $chkUtilGame.Text    = "6. Matikan Xbox Game Bar & Game DVR (Hapus perekam layar game)  [$tagGame]"
    $chkUtilPrinter.Text = "7. Optimasi Printer Jaringan (Matikan SNMP Status & Bidirectional Support)  [$tagPrnt]"

    $nowStr = Get-Date -Format "HH:mm:ss"
    $lblUtilLiveBanner.Text = ("Live Scan Otomatis ({0}): {1} / {2} optimasi sedang aktif pada PC ini." -f $nowStr, $u.ActiveCount, $u.TotalCount)
}

function Sync-GuiFromLiveState {
    $script:LiveState = Get-LiveSystemState
    $h = $script:LiveState.Hardening

    # Hitung status live tiap modul untuk ditampilkan sebagai badge [...] pada label checkbox
    # Catatan UX v2.2: Checkbox tetap mempertahankan centangan target (default siap terapkan dari config.json)
    # agar teknisi di PC baru tidak bingung melihat semua checkbox kosong.
    $allOfficeU = @(Get-LocalUsersDetailed -ExcludeBuiltIn)
    $svcCnt = @($allOfficeU | Where-Object { $_.IsAdmin -and $_.Enabled }).Count
    $opCnt  = @($allOfficeU | Where-Object { (-not $_.IsAdmin) -and $_.Enabled }).Count

    $stAcc = if ($svcCnt -ge 1 -and $opCnt -ge 1) { "$svcCnt Service, $opCnt Operator" } elseif ($svcCnt -ge 1) { "Belum ada Operator" } else { "Cek Manajemen User" }
    $stUac = if ($h.UacHardened) { "Aktif" } else { "Default" }
    $stRan = if ($h.WshDisabled -and $h.AutoRunDisabled) { "Aktif" } else { "Default" }
    $stOff = if ($h.OfficeMacroHardened) { "Aktif" } else { "Default" }
    $stDef = if ($script:LiveState.Defender.CfaMode -ne "Disabled") { $script:LiveState.Defender.CfaMode } else { "Nonaktif" }
    $stFw  = if ($script:LiveState.Firewall.AllProfilesEnabled -and $script:LiveState.Firewall.ToolkitRulesCount -gt 0) { "Aktif" } else { "Default" }
    $stUsb = $script:LiveState.Usb.Mode
    $stChr = "Belum Diatur"
    if ($script:LiveState.Chrome.IsConfigured) {
        if ($script:LiveState.Chrome.Scope -eq "OperatorOnly") {
            $stChr = "Khusus Operator ($($script:LiveState.Chrome.OperatorCount))"
        } elseif ($script:LiveState.Chrome.Scope -eq "GlobalHKLM" -or $script:LiveState.Chrome.Scope -eq "MixedLegacy") {
            $stChr = "HKLM Lama - Terapkan Ulang"
        } else {
            $stChr = "Aktif"
        }
    }

    $stSsh = "Nonaktif"
    try {
        $sshSt = Get-SshServerStatus
        if ($sshSt.ServiceStatus -eq "Running") { $stSsh = "Aktif" }
    } catch {}

    $chkOperator.Text   = "1. Akun Kantor (Service & Operator + RestrictRun, Blokir CMD/Regedit)  [$stAcc]"
    $chkUac.Text        = "2. Hardening UAC (Wajib password Service di Secure Desktop)  [$stUac]"
    $chkRansomware.Text = "3. Anti-Ransomware (WSH, SMBv1, AutoRun, LLMNR), Auto Lock & ACL  [$stRan]"
    $chkOffice.Text     = "4. Keamanan Macro & Protected View Microsoft Office 2021  [$stOff]"
    $chkDefender.Text   = "5. Windows Defender CFA + Whitelist (Accurate, Office 2021, AnyDesk)  [$stDef]"
    $chkFirewall.Text   = "6. Windows Firewall (Blokir SMB 445, Izinkan Accurate 3050 & AnyDesk)  [$stFw]"
    $chkUsb.Text        = "7. Kontrol USB Storage & HP/MTP [PC: $stUsb] -> Target:"
    $chkChrome.Text     = "8. Kebijakan Browser Chrome & Edge (Khusus Role Operator, Service Bebas)  [$stChr]"
    $chkSsh.Text        = "9. OpenSSH Server (Remote Service IT via SSH)  [$stSsh]"

    # Jika PC sudah menerapkan mode USB (Disable/ReadOnly), pertahankan mode aktif itu di dropdown target
    # Jika PC masih default Windows (Enable), biarkan dropdown target mengikuti template config.json (Disable)
    if ($script:LiveState.Usb.Mode -ne "Enable") {
        $cmbUsbModeMain.SelectedItem = $script:LiveState.Usb.Mode
    } elseif ($null -ne $script:Config.usb_storage.mode) {
        $cmbUsbModeMain.SelectedItem = $script:Config.usb_storage.mode
    }
    if ($cmbUsbModeMain.SelectedIndex -lt 0) { $cmbUsbModeMain.SelectedIndex = 0 }

    # Tab 2 (USB & Chrome) selalu mencerminkan kondisi aktual PC secara langsung
    Sync-UsbCheckboxesFromMode -Mode $script:LiveState.Usb.Mode

    if ($script:LiveState.Chrome.IsConfigured) {
        if ($script:LiveState.Chrome.UrlAllowlist.Count -gt 0) {
            Set-SingleColListView -ListViewCtrl $lvChromeAllow -Values @($script:LiveState.Chrome.UrlAllowlist)
        }
        if ($script:LiveState.Chrome.ExtensionAllowlist.Count -gt 0) {
            Set-SingleColListView -ListViewCtrl $lvChromeExtAllow -Values @($script:LiveState.Chrome.ExtensionAllowlist)
        }
    }

    Populate-UsersListView
    Populate-SshAllowedUsersList
    Sync-UtilityTabFromLiveState
    Refresh-SnapshotsDropdown
}

function Get-ChangeDiffSummary {
    param(
        [string[]]$SkipModules,
        [string]$TargetUsbMode,
        [string]$TargetChromeMode,
        [string]$ListMode
    )

    $live = Get-LiveSystemState
    $lines = New-Object System.Collections.ArrayList

    if ($SkipModules -notcontains "operator") {
        $opList = @(Get-AllOperatorRoleUsernames -Config $script:Config)
        if ($opList.Count -gt 0) {
            [void]$lines.Add("- Kebijakan Role Operator: Terapkan Strict App Whitelist (RestrictRun) & Blokir CMD/Regedit pada ($($opList -join ', '))")
        } else {
            [void]$lines.Add("- Kebijakan Role Operator: AlwaysInstallElevated=0 (Info: belum ada akun Operator - buat di Tab Manajemen User)")
        }
    }
    if ($SkipModules -notcontains "uac") {
        $cur = if ($live.Hardening.UacHardened) { "Sudah Ketat" } else { "Default" }
        [void]$lines.Add("- UAC: $cur -> Diperketat (Secure Desktop)")
    }
    if ($SkipModules -notcontains "ransomware") {
        $curW = if ($live.Hardening.WshDisabled) { "WSH Diblokir" } else { "WSH Aktif" }
        [void]$lines.Add("- Anti-Ransomware & Auto Lock: $curW -> Blokir WSH, SMBv1, AutoRun, LLMNR, Auto Lock (Service bebas install .exe/.msi)")
    }
    if ($SkipModules -notcontains "office") {
        $curO = if ($live.Hardening.OfficeMacroHardened) { "Sudah Diatur" } else { "Default" }
        [void]$lines.Add("- Office 2021 Macro: $curO -> Blokir Macro Internet & Protected View")
    }
    if ($SkipModules -notcontains "defender") {
        [void]$lines.Add("- Windows Defender CFA: $($live.Defender.CfaMode) -> $($script:Config.ransomware_and_scripts.defender_controlled_folder_access_mode) (+ Whitelist Aplikasi)")
    }
    if ($SkipModules -notcontains "firewall") {
        [void]$lines.Add("- Windows Firewall: $($live.Firewall.Summary) -> Aktif Semua Profil + Grup WinClientHardening")
    }
    if ($SkipModules -notcontains "usb") {
        [void]$lines.Add("- USB Storage: $($live.Usb.Mode) -> $TargetUsbMode")
    }
    if ($SkipModules -notcontains "chrome") {
        $curC = if ($live.Chrome.IsConfigured) { "$($live.Chrome.ScopeLabel)" } else { "Belum Diatur" }
        [void]$lines.Add("- Chrome & Edge Policy: $curC -> $TargetChromeMode KHUSUS Role Operator, akun Service BEBAS 100% (Mode Daftar: $ListMode)")
    }
    if ($SkipModules -notcontains "ssh") {
        [void]$lines.Add("- OpenSSH Server: Konfigurasi / Aktifkan Remote Service IT")
    }

    if ($lines.Count -eq 0) {
        return "Tidak ada modul yang dicentang untuk diterapkan."
    }
    return ($lines -join "`r`n")
}

function Set-ButtonsEnabled {
    param([bool]$Enabled)
    $btnApply.Enabled           = $Enabled
    $btnScanLive.Enabled        = $Enabled
    $btnLoadTemplate.Enabled    = $Enabled
    $btnGoRestore.Enabled       = $Enabled
    $btnRollback.Enabled        = $Enabled
    $btnRestoreSnapshot.Enabled = ($Enabled -and $script:Snapshots.Count -gt 0)
    $btnCreateSnapNow.Enabled   = $Enabled
    $btnRefresh.Enabled         = $Enabled
    $btnApplyUsb.Enabled        = $Enabled
    $btnApplyChrome.Enabled     = $Enabled
    $btnRevertChrome.Enabled    = $Enabled
    $btnSaveChrome.Enabled      = $Enabled
    $btnPullChromeLive.Enabled  = $Enabled
    $btnAddFwRule.Enabled       = $Enabled
    $btnUpdateFwRule.Enabled    = $Enabled
    $btnDelFwRule.Enabled       = $Enabled
    $btnSaveNetLocal.Enabled    = $Enabled
    $btnApplyFwSsh.Enabled      = $Enabled
    $btnDisableSsh.Enabled      = $Enabled
    $btnBrowseApp.Enabled       = $Enabled
    $btnAddApp.Enabled          = $Enabled
    $btnDelApp.Enabled          = $Enabled
    $btnSaveAppsLocal.Enabled   = $Enabled
    $btnApplyWhitelistNow.Enabled = $Enabled
    $btnUserAdd.Enabled         = $Enabled
    $btnUserRename.Enabled      = $Enabled
    $btnUserRole.Enabled        = $Enabled
    $btnUserResetPw.Enabled     = $Enabled
    $btnUserToggle.Enabled      = $Enabled
    $btnUserDelete.Enabled      = $Enabled
    $btnUtilApply.Enabled       = $Enabled
    $btnUtilCheckAll.Enabled    = $Enabled
    $btnUtilUncheckAll.Enabled  = $Enabled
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
    Populate-UsersListView
    Populate-SshAllowedUsersList
    Sync-UtilityTabFromLiveState
    Refresh-SnapshotsDropdown
})

$btnScanLive.Add_Click({
    Sync-GuiFromLiveState
    Update-DashboardStatus
    [System.Windows.Forms.MessageBox]::Show(
        "Scan Kondisi PC (Live State) selesai!`r`nStatus [...] pada seluruh modul, status USB, daftar Browser aktif, daftar User, dan Snapshot telah diperbarui sesuai kondisi nyata PC.",
        "Live Scan Selesai",
        "OK",
        "Information"
    ) | Out-Null
})

$btnLoadTemplate.Add_Click({
    if (-not (Load-GuiConfig)) { return }
    $choice = [System.Windows.Forms.MessageBox]::Show(
        "Template standar kantor (config.json + config.local.json) akan dimuat ke GUI.`r`n`r`nPilih mode untuk daftar URL Chrome & aturan:`r`n- YES = Gabung (Merge) dengan aturan yang sudah ada di PC [Disarankan]`r`n- NO  = Samakan Total (Replace) sesuai template`r`n- CANCEL = Batal",
        "Muat Template Standar Kantor",
        [System.Windows.Forms.MessageBoxButtons]::YesNoCancel,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    if ($choice -eq [System.Windows.Forms.DialogResult]::Cancel) { return }

    if ($choice -eq [System.Windows.Forms.DialogResult]::Yes) {
        $cmbListApplyMode.SelectedIndex = 0
        $curAllow = Get-SingleColListViewValues -ListViewCtrl $lvChromeAllow
        $curExt   = Get-SingleColListViewValues -ListViewCtrl $lvChromeExtAllow
        Populate-GuiFromConfig
        $mergedAllow = Merge-UniqueStringLists -Existing $curAllow -Incoming @($script:Config.chrome_policy.url_allowlist)
        $mergedExt   = Merge-UniqueStringLists -Existing $curExt   -Incoming @($script:Config.chrome_policy.extension_allowlist)
        Set-SingleColListView -ListViewCtrl $lvChromeAllow    -Values $mergedAllow
        Set-SingleColListView -ListViewCtrl $lvChromeExtAllow -Values $mergedExt
    } else {
        $cmbListApplyMode.SelectedIndex = 1
        Populate-GuiFromConfig
    }
    Update-DashboardStatus
})

$btnGoRestore.Add_Click({
    Refresh-SnapshotsDropdown
    $tabs.SelectedTab = $tabRestore
})

$btnPullChromeLive.Add_Click({
    $live = Get-LiveSystemState
    if (-not $live.Chrome.IsConfigured) {
        [System.Windows.Forms.MessageBox]::Show("Saat ini belum ada kebijakan Browser yang aktif di Registry PC.", "Info Live Browser", "OK", "Information") | Out-Null
        return
    }
    Set-SingleColListView -ListViewCtrl $lvChromeAllow    -Values @($live.Chrome.UrlAllowlist)
    Set-SingleColListView -ListViewCtrl $lvChromeExtAllow -Values @($live.Chrome.ExtensionAllowlist)
    [System.Windows.Forms.MessageBox]::Show("Daftar URL Allowlist & Extension Allowlist yang sedang aktif ($($live.Chrome.ScopeLabel)) berhasil ditarik ke tabel editor.", "Berhasil", "OK", "Information") | Out-Null
})

# Event tombol + Tambah / Hapus & tombol Enter pada tabel URL Allowlist & Extension Allowlist Chrome
$addChromeUrlAction = {
    $cand = $txtChromeUrlInput.Text.Trim()
    if ($cand -eq "") { return }
    # Bersihkan spasi yang tidak sengaja terketik
    $cand = ($cand -replace "\s+", "")
    foreach ($ex in $lvChromeAllow.Items) {
        if ($ex.Text -ieq $cand) {
            $txtChromeUrlInput.Text = ""
            return
        }
    }
    $lvChromeAllow.Items.Add((New-Object System.Windows.Forms.ListViewItem($cand))) | Out-Null
    $txtChromeUrlInput.Text = ""
    $txtChromeUrlInput.Focus()
}
$btnChromeUrlAdd.Add_Click($addChromeUrlAction)
$txtChromeUrlInput.Add_KeyDown({
    if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) {
        $_.SuppressKeyPress = $true
        & $addChromeUrlAction
    }
})
$btnChromeUrlDel.Add_Click({
    foreach ($sel in @($lvChromeAllow.SelectedItems)) {
        $lvChromeAllow.Items.Remove($sel)
    }
})

$addChromeExtAction = {
    $cand = $txtChromeExtInput.Text.Trim()
    if ($cand -eq "") { return }
    $cand = ($cand -replace "\s+", "")
    foreach ($ex in $lvChromeExtAllow.Items) {
        if ($ex.Text -ieq $cand) {
            $txtChromeExtInput.Text = ""
            return
        }
    }
    $lvChromeExtAllow.Items.Add((New-Object System.Windows.Forms.ListViewItem($cand))) | Out-Null
    $txtChromeExtInput.Text = ""
    $txtChromeExtInput.Focus()
}
$btnChromeExtAdd.Add_Click($addChromeExtAction)
$txtChromeExtInput.Add_KeyDown({
    if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) {
        $_.SuppressKeyPress = $true
        & $addChromeExtAction
    }
})
$btnChromeExtDel.Add_Click({
    foreach ($sel in @($lvChromeExtAllow.SelectedItems)) {
        $lvChromeExtAllow.Items.Remove($sel)
    }
})

# ==============================================================================
# EVENT HANDLER TAB MANAJEMEN USER LOKAL
# ==============================================================================
$btnUserRefresh.Add_Click({
    Populate-UsersListView
    Update-DashboardStatus
})

function Show-AddUserDialog {
    param(
        [string]$PresetUsername = "",
        [string]$PresetFullName = "",
        [string]$PresetRole = "Operator"
    )

    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = if ($PresetUsername -ne "") { "Aktifkan Akun Draft: $PresetUsername" } else { "Tambah User Lokal Baru" }
    $dlg.Size = New-Object System.Drawing.Size(420, 355)
    $dlg.StartPosition = "CenterParent"
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.BackColor = [System.Drawing.Color]::White; $dlg.Font = $fontNormal

    New-SmallLabel $dlg 16 14 370 "Username (tanpa spasi/simbol terlarang):" | Out-Null
    $tU = New-Object System.Windows.Forms.TextBox; $tU.Text = $PresetUsername; $tU.Location = New-Object System.Drawing.Point(16, 32); $tU.Size = New-Object System.Drawing.Size(370, 24); $dlg.Controls.Add($tU)

    New-SmallLabel $dlg 16 64 370 "Nama Tampilan di Layar Login (Full Name):" | Out-Null
    $tF = New-Object System.Windows.Forms.TextBox; $tF.Text = $PresetFullName; $tF.Location = New-Object System.Drawing.Point(16, 82); $tF.Size = New-Object System.Drawing.Size(370, 24); $dlg.Controls.Add($tF)

    New-SmallLabel $dlg 16 114 370 "Peran Akun (Role):" | Out-Null
    $cR = New-Object System.Windows.Forms.ComboBox; $cR.DropDownStyle = "DropDownList"; $cR.Location = New-Object System.Drawing.Point(16, 132); $cR.Size = New-Object System.Drawing.Size(370, 24)
    $cR.Items.AddRange(@("Operator", "Service"))
    $cR.SelectedItem = $PresetRole
    if ($cR.SelectedIndex -lt 0) { $cR.SelectedIndex = 0 }
    $dlg.Controls.Add($cR)

    New-SmallLabel $dlg 16 164 370 "Password (minimal 6 karakter):" | Out-Null
    $tP1 = New-Object System.Windows.Forms.TextBox; $tP1.UseSystemPasswordChar = $true; $tP1.Location = New-Object System.Drawing.Point(16, 182); $tP1.Size = New-Object System.Drawing.Size(370, 24); $dlg.Controls.Add($tP1)

    New-SmallLabel $dlg 16 214 370 "Ulangi Password:" | Out-Null
    $tP2 = New-Object System.Windows.Forms.TextBox; $tP2.UseSystemPasswordChar = $true; $tP2.Location = New-Object System.Drawing.Point(16, 232); $tP2.Size = New-Object System.Drawing.Size(370, 24); $dlg.Controls.Add($tP2)

    $bOk = New-Object System.Windows.Forms.Button; $bOk.Text = "Buat User"; $bOk.BackColor = $colorPrimary; $bOk.ForeColor = [System.Drawing.Color]::White; $bOk.FlatStyle = "Flat"; $bOk.Location = New-Object System.Drawing.Point(190, 272); $bOk.Size = New-Object System.Drawing.Size(96, 32); $dlg.Controls.Add($bOk)
    $bCn = New-Object System.Windows.Forms.Button; $bCn.Text = "Batal"; $bCn.BackColor = $colorSecondary; $bCn.ForeColor = [System.Drawing.Color]::White; $bCn.FlatStyle = "Flat"; $bCn.Location = New-Object System.Drawing.Point(294, 272); $bCn.Size = New-Object System.Drawing.Size(92, 32); $dlg.Controls.Add($bCn)

    $dlg.AcceptButton = $bOk
    $dlg.CancelButton = $bCn

    $bOk.Add_Click({
        if ($tU.Text.Trim() -eq "") { [System.Windows.Forms.MessageBox]::Show("Username wajib diisi.", "Validasi", "OK", "Warning") | Out-Null; return }
        if ($tP1.Text.Length -lt 6) { [System.Windows.Forms.MessageBox]::Show("Password minimal 6 karakter.", "Validasi", "OK", "Warning") | Out-Null; return }
        if ($tP1.Text -cne $tP2.Text) { [System.Windows.Forms.MessageBox]::Show("Konfirmasi password tidak cocok.", "Validasi", "OK", "Warning") | Out-Null; return }
        $sec = ConvertTo-SecureString -String $tP1.Text -AsPlainText -Force
        $tP1.Text = ""; $tP2.Text = ""
        $newUser = $tU.Text.Trim()
        $newRole = $cR.SelectedItem.ToString()
        $r = New-ManagedLocalUser -Username $newUser -Password $sec -FullName $tF.Text.Trim() -Role $newRole -Callback $script:GuiLogCallback
        if ($r.Success) {
            if ($newRole -eq "Operator") {
                try {
                    Invoke-ApplyOperatorPolicyToAllOperators -Config $script:Config -OnlyUsername $newUser -Callback $script:GuiLogCallback
                    if ($script:Config.modules.enable_chrome_policy -eq $true -and $null -ne $script:Config.chrome_policy) {
                        Set-ChromePolicy -ChromeConfig $script:Config.chrome_policy -ApplyMode "Merge" -OnlyUsername $newUser -LogCallback $script:GuiLogCallback | Out-Null
                    }
                } catch {
                    & $script:GuiLogCallback "Peringatan sinkronisasi kebijakan Operator baru '$newUser': $($_.Exception.Message)" "WARN"
                }
            }
            [System.Windows.Forms.MessageBox]::Show($r.Message, "Berhasil", "OK", "Information") | Out-Null
            $dlg.Close()
        } else {
            [System.Windows.Forms.MessageBox]::Show($r.Message, "Gagal", "OK", "Error") | Out-Null
        }
    })
    $bCn.Add_Click({ $dlg.Close() })
    [void]$dlg.ShowDialog($form)
    $dlg.Dispose()
    Populate-UsersListView
    Populate-SshAllowedUsersList
    Update-DashboardStatus
}

$lvUsers.Add_SelectedIndexChanged({
    if ($lvUsers.SelectedItems.Count -eq 0) {
        $btnUserToggle.Text = "Aktif / Nonaktifkan"
        return
    }
    $selUser = $lvUsers.SelectedItems[0].Tag
    if ($null -ne $selUser) {
        $btnUserToggle.Text = if ($selUser.Enabled) { "Nonaktifkan User" } else { "Aktifkan User" }
    }
})

$btnUserAdd.Add_Click({
    Show-AddUserDialog
})

$btnUserRename.Add_Click({
    if ($lvUsers.SelectedItems.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Pilih satu user pada daftar terlebih dahulu.", "Info", "OK", "Information") | Out-Null
        return
    }
    $selUser = $lvUsers.SelectedItems[0].Tag
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "Ubah Nama / Rename User: $($selUser.Name)"
    $dlg.Size = New-Object System.Drawing.Size(430, 245)
    $dlg.StartPosition = "CenterParent"
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.BackColor = [System.Drawing.Color]::White; $dlg.Font = $fontNormal

    New-SmallLabel $dlg 16 14 380 "Nama Tampilan di Layar Login (Full Name - selalu aman):" | Out-Null
    $tF = New-Object System.Windows.Forms.TextBox; $tF.Text = $selUser.FullName; $tF.Location = New-Object System.Drawing.Point(16, 32); $tF.Size = New-Object System.Drawing.Size(380, 24); $dlg.Controls.Add($tF)

    New-SmallLabel $dlg 16 66 380 "Username Baru (biarkan tetap bila hanya ubah Nama Tampilan):" | Out-Null
    $tU = New-Object System.Windows.Forms.TextBox; $tU.Text = $selUser.Name; $tU.Location = New-Object System.Drawing.Point(16, 84); $tU.Size = New-Object System.Drawing.Size(380, 24); $dlg.Controls.Add($tU)
    if ($selUser.IsBuiltIn) { $tU.Enabled = $false }

    $lNote = New-Object System.Windows.Forms.Label
    $lNote.Text = "Info Windows: Rename username tidak mengubah nama folder C:\Users lama. Akun built-in Windows dilindungi dari rename username."
    $lNote.ForeColor = [System.Drawing.Color]::DimGray; $lNote.Location = New-Object System.Drawing.Point(16, 114); $lNote.Size = New-Object System.Drawing.Size(380, 34); $dlg.Controls.Add($lNote)

    $bOk = New-Object System.Windows.Forms.Button; $bOk.Text = "Simpan"; $bOk.BackColor = $colorPrimary; $bOk.ForeColor = [System.Drawing.Color]::White; $bOk.FlatStyle = "Flat"; $bOk.Location = New-Object System.Drawing.Point(200, 158); $bOk.Size = New-Object System.Drawing.Size(96, 32); $dlg.Controls.Add($bOk)
    $bCn = New-Object System.Windows.Forms.Button; $bCn.Text = "Batal"; $bCn.BackColor = $colorSecondary; $bCn.ForeColor = [System.Drawing.Color]::White; $bCn.FlatStyle = "Flat"; $bCn.Location = New-Object System.Drawing.Point(304, 158); $bCn.Size = New-Object System.Drawing.Size(92, 32); $dlg.Controls.Add($bCn)

    $bOk.Add_Click({
        $r = Rename-ManagedLocalUser -CurrentUsername $selUser.Name -NewUsername $tU.Text.Trim() -NewFullName $tF.Text.Trim() -Callback $script:GuiLogCallback
        if ($r.Success) {
            [System.Windows.Forms.MessageBox]::Show($r.Message, "Berhasil", "OK", "Information") | Out-Null
            $dlg.Close()
        } else {
            [System.Windows.Forms.MessageBox]::Show($r.Message, "Gagal / Ditolak", "OK", "Warning") | Out-Null
        }
    })
    $bCn.Add_Click({ $dlg.Close() })
    [void]$dlg.ShowDialog($form)
    $dlg.Dispose()
    Populate-UsersListView
    Populate-SshAllowedUsersList
    Update-DashboardStatus
})

$btnUserRole.Add_Click({
    if ($lvUsers.SelectedItems.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Pilih satu user pada daftar terlebih dahulu.", "Info", "OK", "Information") | Out-Null
        return
    }
    $selUser = $lvUsers.SelectedItems[0].Tag
    $targetRole = if ($selUser.IsAdmin) { "Operator" } else { "Service" }
    $effectNote = if ($targetRole -eq "Operator") {
        "Pembatasan Role Operator (Strict App Whitelist / RestrictRun, blokir CMD & Regedit, serta Chrome & Edge Whitelist-Only) akan otomatis diterapkan."
    } else {
        "Seluruh pembatasan Operator (RestrictRun, CMD, Regedit, serta blokir situs Chrome & Edge) akan otomatis dicabut sehingga akun bebas penuh sebagai Service."
    }
    $ask = [System.Windows.Forms.MessageBox]::Show(
        "Ubah peran akun '$($selUser.Name)' dari '$($selUser.Role)' menjadi '$targetRole'?`r`n`r`n$effectNote",
        "Konfirmasi Ubah Role",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    if ($ask -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    $r = Set-ManagedLocalUserRole -Username $selUser.Name -NewRole $targetRole -Callback $script:GuiLogCallback
    if ($r.Success) {
        try {
            if ($targetRole -eq "Operator") {
                Invoke-ApplyOperatorPolicyToAllOperators -Config $script:Config -OnlyUsername $selUser.Name -Callback $script:GuiLogCallback
                if ($script:Config.modules.enable_chrome_policy -eq $true -and $null -ne $script:Config.chrome_policy) {
                    Set-ChromePolicy -ChromeConfig $script:Config.chrome_policy -ApplyMode "Merge" -OnlyUsername $selUser.Name -LogCallback $script:GuiLogCallback | Out-Null
                }
            } else {
                Clear-OperatorUserHivePolicy -Username $selUser.Name -Callback $script:GuiLogCallback
                Clear-UserBrowserPolicy -Username $selUser.Name -LogCallback $script:GuiLogCallback | Out-Null
                Sync-OperatorProfileSrpRules -Config $script:Config -Callback $script:GuiLogCallback
            }
        } catch {
            & $script:GuiLogCallback "Peringatan sinkronisasi kebijakan hive untuk '$($selUser.Name)': $($_.Exception.Message)" "WARN"
        }
    }
    $icon = if ($r.Success) { "Information" } else { "Warning" }
    [System.Windows.Forms.MessageBox]::Show($r.Message, "Ubah Role User", "OK", $icon) | Out-Null
    Populate-UsersListView
    Populate-SshAllowedUsersList
    Update-DashboardStatus
})

$btnUserResetPw.Add_Click({
    if ($lvUsers.SelectedItems.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Pilih satu user pada daftar terlebih dahulu.", "Info", "OK", "Information") | Out-Null
        return
    }
    $selUser = $lvUsers.SelectedItems[0].Tag
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "Reset Password: $($selUser.Name)"
    $dlg.Size = New-Object System.Drawing.Size(400, 210)
    $dlg.StartPosition = "CenterParent"
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.BackColor = [System.Drawing.Color]::White; $dlg.Font = $fontNormal

    New-SmallLabel $dlg 16 14 350 "Password Baru untuk '$($selUser.Name)' (min. 6 karakter):" | Out-Null
    $p1 = New-Object System.Windows.Forms.TextBox; $p1.UseSystemPasswordChar = $true; $p1.Location = New-Object System.Drawing.Point(16, 32); $p1.Size = New-Object System.Drawing.Size(350, 24); $dlg.Controls.Add($p1)
    New-SmallLabel $dlg 16 64 350 "Ulangi Password Baru:" | Out-Null
    $p2 = New-Object System.Windows.Forms.TextBox; $p2.UseSystemPasswordChar = $true; $p2.Location = New-Object System.Drawing.Point(16, 82); $p2.Size = New-Object System.Drawing.Size(350, 24); $dlg.Controls.Add($p2)

    $bOk = New-Object System.Windows.Forms.Button; $bOk.Text = "Simpan"; $bOk.BackColor = $colorPrimary; $bOk.ForeColor = [System.Drawing.Color]::White; $bOk.FlatStyle = "Flat"; $bOk.Location = New-Object System.Drawing.Point(172, 122); $bOk.Size = New-Object System.Drawing.Size(96, 32); $dlg.Controls.Add($bOk)
    $bCn = New-Object System.Windows.Forms.Button; $bCn.Text = "Batal"; $bCn.BackColor = $colorSecondary; $bCn.ForeColor = [System.Drawing.Color]::White; $bCn.FlatStyle = "Flat"; $bCn.Location = New-Object System.Drawing.Point(274, 122); $bCn.Size = New-Object System.Drawing.Size(92, 32); $dlg.Controls.Add($bCn)

    $bOk.Add_Click({
        if ($p1.Text.Length -lt 6) { [System.Windows.Forms.MessageBox]::Show("Password minimal 6 karakter.", "Validasi", "OK", "Warning") | Out-Null; return }
        if ($p1.Text -cne $p2.Text) { [System.Windows.Forms.MessageBox]::Show("Konfirmasi password tidak cocok.", "Validasi", "OK", "Warning") | Out-Null; return }
        $sec = ConvertTo-SecureString -String $p1.Text -AsPlainText -Force
        $p1.Text = ""; $p2.Text = ""
        $r = Set-ManagedLocalUserPassword -Username $selUser.Name -NewPassword $sec -Callback $script:GuiLogCallback
        if ($r.Success) {
            [System.Windows.Forms.MessageBox]::Show($r.Message, "Berhasil", "OK", "Information") | Out-Null
            $dlg.Close()
        } else {
            [System.Windows.Forms.MessageBox]::Show($r.Message, "Gagal", "OK", "Error") | Out-Null
        }
    })
    $bCn.Add_Click({ $dlg.Close() })
    [void]$dlg.ShowDialog($form)
    $dlg.Dispose()
})

$btnUserToggle.Add_Click({
    if ($lvUsers.SelectedItems.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Pilih satu user pada daftar terlebih dahulu.", "Info", "OK", "Information") | Out-Null
        return
    }
    $selUser = $lvUsers.SelectedItems[0].Tag
    $newState = -not $selUser.Enabled
    $actText  = if ($newState) { "MENGAKTIFKAN" } else { "MENONAKTIFKAN" }
    $ask = [System.Windows.Forms.MessageBox]::Show("Apakah Anda yakin ingin $actText akun '$($selUser.Name)'?", "Konfirmasi", "YesNo", "Question")
    if ($ask -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    $r = Set-ManagedLocalUserEnabled -Username $selUser.Name -Enable $newState -Callback $script:GuiLogCallback
    $icon = if ($r.Success) { "Information" } else { "Warning" }
    [System.Windows.Forms.MessageBox]::Show($r.Message, "Status User", "OK", $icon) | Out-Null
    Populate-UsersListView
    Update-DashboardStatus
})

$btnUserDelete.Add_Click({
    if ($lvUsers.SelectedItems.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Pilih satu user pada daftar terlebih dahulu.", "Info", "OK", "Information") | Out-Null
        return
    }
    $selUser = $lvUsers.SelectedItems[0].Tag

    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "Konfirmasi Hapus User: $($selUser.Name)"
    $dlg.Size = New-Object System.Drawing.Size(440, 215)
    $dlg.StartPosition = "CenterParent"
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.BackColor = [System.Drawing.Color]::White; $dlg.Font = $fontNormal

    $lblWarn = New-Object System.Windows.Forms.Label
    $lblWarn.Text = "PERINGATAN: Akun lokal '$($selUser.Name)' (Role: $($selUser.Role)) akan dihapus secara permanen dari Windows."
    $lblWarn.ForeColor = [System.Drawing.Color]::FromArgb(153, 27, 27)
    $lblWarn.Font = $fontBold
    $lblWarn.Location = New-Object System.Drawing.Point(16, 16)
    $lblWarn.Size = New-Object System.Drawing.Size(396, 40)
    $dlg.Controls.Add($lblWarn)

    $chkDelProf = New-Object System.Windows.Forms.CheckBox
    $chkDelProf.Text = "Sekalian hapus folder profil C:\Users\$($selUser.Name) (bersih total)"
    $chkDelProf.UseMnemonic = $false
    $chkDelProf.Checked = $false
    $chkDelProf.Location = New-Object System.Drawing.Point(16, 66)
    $chkDelProf.Size = New-Object System.Drawing.Size(396, 24)
    $dlg.Controls.Add($chkDelProf)

    $lblNote = New-Object System.Windows.Forms.Label
    $lblNote.Text = "Pastikan tidak ada data penting di Desktop/Documents user tersebut jika opsi hapus folder dicentang."
    $lblNote.ForeColor = [System.Drawing.Color]::DimGray
    $lblNote.Location = New-Object System.Drawing.Point(16, 94)
    $lblNote.Size = New-Object System.Drawing.Size(396, 30)
    $dlg.Controls.Add($lblNote)

    $bDel = New-Object System.Windows.Forms.Button; $bDel.Text = "Hapus User"; $bDel.BackColor = $colorDanger; $bDel.ForeColor = [System.Drawing.Color]::White; $bDel.FlatStyle = "Flat"; $bDel.Location = New-Object System.Drawing.Point(210, 134); $bDel.Size = New-Object System.Drawing.Size(102, 32); $dlg.Controls.Add($bDel)
    $bCn  = New-Object System.Windows.Forms.Button; $bCn.Text = "Batal"; $bCn.BackColor = $colorSecondary; $bCn.ForeColor = [System.Drawing.Color]::White; $bCn.FlatStyle = "Flat"; $bCn.Location = New-Object System.Drawing.Point(320, 134); $bCn.Size = New-Object System.Drawing.Size(92, 32); $dlg.Controls.Add($bCn)

    $delState = @{ Confirmed = $false; RemoveProfile = $false }
    $bDel.Add_Click({
        $delState.Confirmed     = $true
        $delState.RemoveProfile = [bool]$chkDelProf.Checked
        $dlg.Close()
    })
    $bCn.Add_Click({ $dlg.Close() })
    [void]$dlg.ShowDialog($form)
    $dlg.Dispose()

    if (-not $delState.Confirmed) { return }

    $r = Remove-ManagedLocalUser -Username $selUser.Name -RemoveProfile:$delState.RemoveProfile -Callback $script:GuiLogCallback
    if ($r.Success) {
        try { Sync-OperatorProfileSrpRules -Config $script:Config -Callback $script:GuiLogCallback } catch {}
    }
    $icon = if ($r.Success) { "Information" } else { "Warning" }
    [System.Windows.Forms.MessageBox]::Show($r.Message, "Hapus User", "OK", $icon) | Out-Null
    Populate-UsersListView
    Populate-SshAllowedUsersList
    Update-DashboardStatus
})

# ==============================================================================
# EVENT HANDLER TAB BACKUP & ROLLBACK (EXACT SNAPSHOT + MANUAL BACKUP)
# ==============================================================================
$cmbSnapshots.Add_SelectedIndexChanged({
    $idx = $cmbSnapshots.SelectedIndex
    if ($idx -ge 0 -and $idx -lt $script:Snapshots.Count) {
        $s = $script:Snapshots[$idx]
        $lblSnapInfo.Text = ("Folder: {0}`r`nPC: {1} | Dibuat oleh: {2} | File Registry: {3} | Backup Firewall .wfw: {4}" -f `
            $s.BackupPath, $s.ComputerName, $s.CreatedBy, $s.RegCount, $(if ($s.HasFirewall) { "Ada" } else { "Tidak" }))
    }
})

$btnRefreshSnaps.Add_Click({
    Refresh-SnapshotsDropdown
})

$btnOpenBackupsDir.Add_Click({
    if (Test-Path $script:GuiBackupsDir) {
        Start-Process explorer.exe $script:GuiBackupsDir
    }
})

$btnCreateSnapNow.Add_Click({
    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        $res = New-SystemBackupSnapshot -Reason "Backup Manual via GUI" -IncludeRestorePoint -DryRun:$chkDryRun.Checked -Callback $script:GuiLogCallback
        Refresh-SnapshotsDropdown
        if ($res.Success) {
            [System.Windows.Forms.MessageBox]::Show("Backup Snapshot manual berhasil disimpan:`r`n$($res.BackupPath)", "Backup Berhasil", "OK", "Information") | Out-Null
        } else {
            [System.Windows.Forms.MessageBox]::Show("Backup gagal dibuat. Periksa tab Log Eksekusi.", "Backup Gagal", "OK", "Error") | Out-Null
        }
    } finally {
        Set-ButtonsEnabled $true
    }
})

$btnRestoreSnapshot.Add_Click({
    $idx = $cmbSnapshots.SelectedIndex
    if ($idx -lt 0 -or $idx -ge $script:Snapshots.Count) {
        [System.Windows.Forms.MessageBox]::Show("Tidak ada snapshot backup yang terpilih.", "Informasi", "OK", "Warning") | Out-Null
        return
    }
    $selSnap = $script:Snapshots[$idx]
    $isDry   = $chkDryRun.Checked
    $ask = [System.Windows.Forms.MessageBox]::Show(
        "Pulihkan PC persis ke kondisi Snapshot berikut?`r`n`r`nID: $($selSnap.BackupId)`r`nWaktu: $($selSnap.CreatedAt)`r`nAlasan: $($selSnap.Reason)`r`n`r`nRegistry, Firewall, sshd_config, Defender CFA, dan ExecutionPolicy akan dikembalikan persis seperti sebelum snapshot. Akun User tidak dihapus.",
        "Konfirmasi Exact Restore Snapshot",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )
    if ($ask -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        $ok = Invoke-SnapshotRollback -TargetSnapshotPath $selSnap.BackupPath -DryRun:$isDry -Callback $script:GuiLogCallback
        Sync-GuiFromLiveState
        Update-DashboardStatus
        if ($ok) {
            [System.Windows.Forms.MessageBox]::Show("Exact Restore Snapshot selesai! Disarankan restart PC agar layanan pulih penuh.", "Pemulihan Selesai", "OK", "Information") | Out-Null
        }
    } finally {
        Set-ButtonsEnabled $true
    }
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

# Terapkan Hardening Utama (Dengan Preview Perubahan / Diff + Mode Merge/Replace)
$btnApply.Add_Click({
    $isDry = $chkDryRun.Checked
    $listMode = if ($cmbListApplyMode.SelectedIndex -eq 1) { "Replace" } else { "Merge" }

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

    if ($skip.Count -eq 9) {
        [System.Windows.Forms.MessageBox]::Show("Belum ada modul yang dicentang. Centang minimal 1 modul atau klik 'Muat Template Kantor'.", "Tidak Ada Modul", "OK", "Information") | Out-Null
        return
    }

    $diffSummary = Get-ChangeDiffSummary `
        -SkipModules $skip `
        -TargetUsbMode $cmbUsbModeMain.SelectedItem.ToString() `
        -TargetChromeMode "whitelist_only" `
        -ListMode $listMode

    $modeMsg = "MENERAPKAN PERUBAHAN (Backup otomatis wajib dibuat di backups\)"
    if ($isDry) { $modeMsg = "MENJALANKAN MODE SIMULASI (DRY-RUN)" }

    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "$modeMsg`r`n`r`nRingkasan Perubahan (Diff):`r`n$diffSummary`r`n`r`nLanjutkan sekarang?",
        "Preview Perubahan & Konfirmasi",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false

    try {
        $ok = Invoke-HardeningAll `
            -ConfigFilePath $script:GuiConfigPath `
            -DryRun:$isDry `
            -SkipModules $skip `
            -OverrideUsbMode $cmbUsbModeMain.SelectedItem.ToString() `
            -OverrideChromeMode "whitelist_only" `
            -ListApplyMode $listMode `
            -Callback $script:GuiLogCallback

        Sync-GuiFromLiveState
        Update-DashboardStatus
        if ($ok) {
            [System.Windows.Forms.MessageBox]::Show("Proses selesai! Backup tersimpan di folder backups\ dan log tersimpan di folder logs\.", "Selesai", "OK", "Information") | Out-Null
        } else {
            [System.Windows.Forms.MessageBox]::Show("Proses dihentikan atau terdapat kesalahan. Periksa tab Log Eksekusi.", "Peringatan", "OK", "Warning") | Out-Null
        }
    } finally {
        Set-ButtonsEnabled $true
    }
})

# Rollback Cadangan (Reset Total ke Default Windows)
$btnRollback.Add_Click({
    $isDry = $chkDryRun.Checked
    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "RESET TOTAL KE DEFAULT WINDOWS:`r`nApakah Anda yakin ingin menghapus seluruh kebijakan (USB, Chrome/Edge, OpenSSH, WSH, SRP, UAC, Office, Defender CFA, Firewall toolkit) ke default Windows?`r`n`r`nTip: Jika hanya ingin batal perubahan terakhir, gunakan 'Pulihkan ke Snapshot Terpilih'.`r`nAkun Service & Operator TIDAK dihapus otomatis.",
        "Konfirmasi Reset Total Default Windows",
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

        Sync-GuiFromLiveState
        Update-DashboardStatus
        if ($ok) {
            [System.Windows.Forms.MessageBox]::Show("Reset Total ke Default Windows selesai! Disarankan restart komputer agar semua layanan kembali normal.", "Reset Selesai", "OK", "Information") | Out-Null
        }
    } finally {
        Set-ButtonsEnabled $true
    }
})

# Event interaksi Checkbox USB (sub-opsi ReadOnly hanya aktif saat Blokir USB dicentang)
$chkUsbBlock.Add_CheckedChanged({
    if ($chkUsbBlock.Checked) {
        $chkUsbReadOnly.Enabled = $true
    } else {
        $chkUsbReadOnly.Checked = $false
        $chkUsbReadOnly.Enabled = $false
    }
})

# Terapkan Kebijakan USB dari Checkbox State (dengan Backup Snapshot Fail-Safe otomatis)
$btnApplyUsb.Add_Click({
    $targetMode = Get-UsbModeFromCheckboxes
    $blockMtp   = [bool]$chkUsbBlockMtp.Checked
    $isDry      = $chkDryRun.Checked

    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        if (-not $isDry) {
            $snap = New-SystemBackupSnapshot -Reason ("Kebijakan USB -> " + $targetMode + " (MTP=" + $blockMtp + ")") -Callback $script:GuiLogCallback
            if (-not $snap.Success) {
                [System.Windows.Forms.MessageBox]::Show("FAIL-SAFE: Backup gagal dibuat, perubahan USB dibatalkan.", "Backup Gagal", "OK", "Error") | Out-Null
                return
            }
        }
        $ok = Set-UsbStoragePolicy -Mode $targetMode -BlockMobileMtp:$blockMtp -DryRun:$isDry -LogCallback $script:GuiLogCallback
        Refresh-SnapshotsDropdown
        Update-DashboardStatus
        if ($ok) {
            $cmbUsbModeMain.SelectedItem = $targetMode
            Sync-UsbCheckboxesFromMode -Mode $targetMode
        }
    } finally {
        Set-ButtonsEnabled $true
    }
})

# Simpan daftar URL & Extension Allowlist Browser ke config.local.json (Strict Whitelist-Only)
$btnSaveChrome.Add_Click({
    try {
        if ($txtChromeUrlInput.Text.Trim() -ne "") { & $addChromeUrlAction }
        if ($txtChromeExtInput.Text.Trim() -ne "") { & $addChromeExtAction }
        $allowLines = Get-SingleColListViewValues -ListViewCtrl $lvChromeAllow
        $extLines   = Get-SingleColListViewValues -ListViewCtrl $lvChromeExtAllow

        $script:Config.chrome_policy.mode                = "whitelist_only"
        $script:Config.chrome_policy.url_allowlist       = $allowLines
        $script:Config.chrome_policy.extension_allowlist = $extLines

        $partial = [PSCustomObject]@{
            chrome_policy = [PSCustomObject]@{
                mode                = "whitelist_only"
                url_allowlist       = @($allowLines)
                extension_allowlist = @($extLines)
            }
        }
        $savedPath = Save-LocalConfigOverride -BaseConfigPath $script:GuiConfigPath -PartialOverride $partial
        Update-DashboardStatus

        [System.Windows.Forms.MessageBox]::Show("Pengaturan Browser (Strict Whitelist-Only) berhasil disimpan ke:`r`n$savedPath`r`n`r`nFile config.json default tetap bersih untuk Git.", "Tersimpan (Dual JSON)", "OK", "Information") | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Gagal menyimpan config.local.json: $($_.Exception.Message)", "Error", "OK", "Error") | Out-Null
    }
})

# Terapkan Whitelist Aplikasi sekarang (simpan ke config.local.json + update Operator RestrictRun + Defender CFA + Firewall)
$btnApplyWhitelistNow.Add_Click({
    $btnSaveAppsLocal.PerformClick()
    $isDry = $chkDryRun.Checked
    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        if (-not $isDry) {
            $snap = New-SystemBackupSnapshot -Reason "Sebelum Terapkan Whitelist Aplikasi (RestrictRun + CFA + FW)" -Callback $script:GuiLogCallback
            if (-not $snap.Success) {
                [System.Windows.Forms.MessageBox]::Show("FAIL-SAFE: Backup gagal dibuat, proses dibatalkan.", "Backup Gagal", "OK", "Error") | Out-Null
                return
            }
        }
        # 1. Perbarui Strict App Whitelist (RestrictRun) di SELURUH akun ber-Role Operator
        Invoke-ApplyOperatorPolicyToAllOperators -Config $script:Config -DryRun:$isDry -Callback $script:GuiLogCallback
        # 2. Perbarui Defender CFA Whitelist & Windows Firewall
        Invoke-DefenderAndWhitelistHardening -Config $script:Config -SysInfo $script:SysInfo -DryRun:$isDry -Callback $script:GuiLogCallback
        Invoke-FirewallHardening -Config $script:Config -DryRun:$isDry -Callback $script:GuiLogCallback
        Refresh-SnapshotsDropdown
        Update-DashboardStatus
        [System.Windows.Forms.MessageBox]::Show("Whitelist Aplikasi berhasil diterapkan ke seluruh akun Role Operator (RestrictRun), Defender CFA, dan Firewall!", "Whitelist Aktif", "OK", "Information") | Out-Null
    } finally {
        Set-ButtonsEnabled $true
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
            enabled   = [bool]$it.Checked
        }
    }
    $script:Config.firewall | Add-Member -MemberType NoteProperty -Name "custom_rules" -Value @($rules) -Force

    $sshPortNum = 22
    $parsedPort = 0
    if ([int]::TryParse($txtSshPort.Text.Trim(), [ref]$parsedPort) -and $parsedPort -ge 1 -and $parsedPort -le 65535) {
        $sshPortNum = $parsedPort
    }
    $sshUsers = @()
    foreach ($checkedItem in $clbSshUsers.CheckedItems) {
        $uStr = [string]$checkedItem
        if ($uStr.Trim() -ne "") { $sshUsers += $uStr.Trim() }
    }
    if ($sshUsers.Count -eq 0) { $sshUsers = @("Service") }

    $sshSources = @()
    foreach ($sIt in $lbSshSources.Items) {
        $sStr = [string]$sIt
        if ($sStr.Trim() -ne "") { $sshSources += $sStr.Trim() }
    }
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

# Jendela Pop-up Tambah / Edit Aturan Firewall (lega, tanpa input koma, IP 1 per baris)
function Show-FirewallRuleDialog {
    param(
        [string]$Title = "Tambah Aturan Firewall",
        [string]$InitName = "",
        [string]$InitDir = "Both",
        [string]$InitProto = "TCP",
        [string]$InitPort = "5100",
        [string]$InitIp = "LocalSubnet",
        [string]$InitAction = "Allow"
    )

    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = $Title
    $dlg.Size = New-Object System.Drawing.Size(520, 480)
    $dlg.StartPosition = "CenterParent"
    $dlg.FormBorderStyle = "Sizable"
    $dlg.MinimumSize = New-Object System.Drawing.Size(486, 460)
    $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.BackColor = [System.Drawing.Color]::White; $dlg.Font = $fontNormal

    New-SmallLabel $dlg 16 14 468 "Nama Aturan (misal: Middleware Alat Hematologi Mindray):" | Out-Null
    $dName = New-Object System.Windows.Forms.TextBox
    $dName.Text = $InitName
    $dName.Location = New-Object System.Drawing.Point(16, 32)
    $dName.Size = New-Object System.Drawing.Size(468, 24)
    $dlg.Controls.Add($dName)

    New-SmallLabel $dlg 16  66 150 "Arah Lalu Lintas:" | Out-Null
    New-SmallLabel $dlg 178 66 146 "Protokol:" | Out-Null
    New-SmallLabel $dlg 336 66 148 "Aksi:" | Out-Null

    $dDir = New-Object System.Windows.Forms.ComboBox
    $dDir.DropDownStyle = "DropDownList"
    $dDir.Location = New-Object System.Drawing.Point(16, 84)
    $dDir.Size = New-Object System.Drawing.Size(150, 24)
    $dDir.Items.AddRange(@("Both (In+Out)", "Outbound (Keluar)", "Inbound (Masuk)"))
    if ($InitDir -ieq "Inbound") { $dDir.SelectedIndex = 2 } elseif ($InitDir -ieq "Outbound") { $dDir.SelectedIndex = 1 } else { $dDir.SelectedIndex = 0 }
    $dlg.Controls.Add($dDir)

    $dProto = New-Object System.Windows.Forms.ComboBox
    $dProto.DropDownStyle = "DropDownList"
    $dProto.Location = New-Object System.Drawing.Point(178, 84)
    $dProto.Size = New-Object System.Drawing.Size(146, 24)
    $dProto.Items.AddRange(@("TCP", "UDP", "TCP+UDP", "ICMPv4", "Any"))
    $dProto.SelectedItem = $InitProto
    if ($dProto.SelectedIndex -lt 0) { $dProto.SelectedIndex = 0 }
    $dlg.Controls.Add($dProto)

    $dAction = New-Object System.Windows.Forms.ComboBox
    $dAction.DropDownStyle = "DropDownList"
    $dAction.Location = New-Object System.Drawing.Point(336, 84)
    $dAction.Size = New-Object System.Drawing.Size(148, 24)
    $dAction.Items.AddRange(@("Allow", "Block"))
    $dAction.SelectedItem = $InitAction
    if ($dAction.SelectedIndex -lt 0) { $dAction.SelectedIndex = 0 }
    $dlg.Controls.Add($dAction)

    New-SmallLabel $dlg 16 118 468 "Port (pilih preset atau ketik bebas, misal 9100 / 5100 / 515,631 / Any):" | Out-Null
    $dPort = New-Object System.Windows.Forms.ComboBox
    $dPort.DropDownStyle = "DropDown"
    $dPort.Location = New-Object System.Drawing.Point(16, 136)
    $dPort.Size = New-Object System.Drawing.Size(468, 24)
    $dPort.Items.AddRange(@("Any", "9100", "5100", "3050", "7070", "445", "515,631", "80,443"))
    $dPort.Text = if ($InitPort -ne "") { $InitPort } else { "Any" }
    $dlg.Controls.Add($dPort)

    New-SmallLabel $dlg 16 170 468 "Target IP / Subnet:" | Out-Null
    $dIpMode = New-Object System.Windows.Forms.ComboBox
    $dIpMode.DropDownStyle = "DropDownList"
    $dIpMode.Location = New-Object System.Drawing.Point(16, 188)
    $dIpMode.Size = New-Object System.Drawing.Size(468, 24)
    $dIpMode.Items.AddRange(@(
        "LocalSubnet (Semua perangkat 1 jaringan LAN lokal)",
        "Any (Semua jaringan / LAN & Internet)",
        "127.0.0.1 (Localhost / PC ini saja)",
        "Daftar IP / Subnet Khusus (isi ke bawah di kotak berikut)"
    ))
    $dlg.Controls.Add($dIpMode)

    New-SmallLabel $dlg 16 220 468 "Daftar IP / Subnet Khusus (ketik 1 IP/subnet lalu klik '+ Tambah', tanpa koma):" | Out-Null
    $dIpInput = New-Object System.Windows.Forms.TextBox
    $dIpInput.Font = $fontMono
    $dIpInput.Location = New-Object System.Drawing.Point(16, 238)
    $dIpInput.Size = New-Object System.Drawing.Size(316, 24)
    $dlg.Controls.Add($dIpInput)

    $bIpAdd = New-Object System.Windows.Forms.Button
    $bIpAdd.Text = "+ Tambah"
    $bIpAdd.Font = $fontNormal
    $bIpAdd.BackColor = $colorPrimary
    $bIpAdd.ForeColor = [System.Drawing.Color]::White
    $bIpAdd.FlatStyle = "Flat"
    $bIpAdd.Location = New-Object System.Drawing.Point(338, 237)
    $bIpAdd.Size = New-Object System.Drawing.Size(74, 26)
    $dlg.Controls.Add($bIpAdd)

    $bIpDel = New-Object System.Windows.Forms.Button
    $bIpDel.Text = "Hapus"
    $bIpDel.Font = $fontNormal
    $bIpDel.BackColor = $colorDanger
    $bIpDel.ForeColor = [System.Drawing.Color]::White
    $bIpDel.FlatStyle = "Flat"
    $bIpDel.Location = New-Object System.Drawing.Point(418, 237)
    $bIpDel.Size = New-Object System.Drawing.Size(66, 26)
    $dlg.Controls.Add($bIpDel)

    $dIpTable = New-Object System.Windows.Forms.ListView
    $dIpTable.View = "Details"
    $dIpTable.FullRowSelect = $true
    $dIpTable.GridLines = $true
    $dIpTable.Font = $fontMono
    $dIpTable.Location = New-Object System.Drawing.Point(16, 268)
    $dIpTable.Size = New-Object System.Drawing.Size(468, 122)
    $dIpTable.Columns.Add("Alamat IP / Subnet", 442) | Out-Null
    $dlg.Controls.Add($dIpTable)

    $addIpRowAction = {
        $cand = $dIpInput.Text.Trim()
        if ($cand -eq "") { return }
        foreach ($ex in $dIpTable.Items) {
            if ($ex.Text -ieq $cand) {
                $dIpInput.Text = ""
                return
            }
        }
        $dIpTable.Items.Add((New-Object System.Windows.Forms.ListViewItem($cand))) | Out-Null
        $dIpInput.Text = ""
        $dIpInput.Focus()
    }
    $bIpAdd.Add_Click($addIpRowAction)
    $dIpInput.Add_KeyDown({
        if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) {
            $_.SuppressKeyPress = $true
            & $addIpRowAction
        }
    })
    $bIpDel.Add_Click({
        foreach ($selIp in @($dIpTable.SelectedItems)) {
            $dIpTable.Items.Remove($selIp)
        }
    })

    $setIpTableEnabled = {
        param([bool]$On)
        $dIpInput.Enabled = $On
        $bIpAdd.Enabled   = $On
        $bIpDel.Enabled   = $On
        $dIpTable.Enabled = $On
    }

    $ipTrim = $InitIp.Trim()
    if ($ipTrim -ieq "LocalSubnet" -or $ipTrim -eq "") {
        $dIpMode.SelectedIndex = 0
        & $setIpTableEnabled $false
    } elseif ($ipTrim -ieq "Any") {
        $dIpMode.SelectedIndex = 1
        & $setIpTableEnabled $false
    } elseif ($ipTrim -ieq "127.0.0.1" -or $ipTrim -ieq "localhost") {
        $dIpMode.SelectedIndex = 2
        & $setIpTableEnabled $false
    } else {
        $dIpMode.SelectedIndex = 3
        & $setIpTableEnabled $true
        $lines = @($ipTrim -split "[\r\n,]+" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
        foreach ($ln in $lines) {
            $dIpTable.Items.Add((New-Object System.Windows.Forms.ListViewItem($ln))) | Out-Null
        }
    }

    $dIpMode.Add_SelectedIndexChanged({
        $isCustom = ($dIpMode.SelectedIndex -eq 3)
        & $setIpTableEnabled $isCustom
        if ($isCustom) { $dIpInput.Focus() }
    })

    $bOk = New-Object System.Windows.Forms.Button; $bOk.Text = "Simpan Aturan"; $bOk.Font = $fontBold; $bOk.BackColor = $colorPrimary; $bOk.ForeColor = [System.Drawing.Color]::White; $bOk.FlatStyle = "Flat"; $bOk.Location = New-Object System.Drawing.Point(254, 398); $bOk.Size = New-Object System.Drawing.Size(130, 34); $dlg.Controls.Add($bOk)
    $bCn = New-Object System.Windows.Forms.Button; $bCn.Text = "Batal"; $bCn.BackColor = $colorSecondary; $bCn.ForeColor = [System.Drawing.Color]::White; $bCn.FlatStyle = "Flat"; $bCn.Location = New-Object System.Drawing.Point(392, 398); $bCn.Size = New-Object System.Drawing.Size(92, 34); $dlg.Controls.Add($bCn)

    $dlg.CancelButton = $bCn
    $outRes = @{ Saved = $false }

    $bOk.Add_Click({
        $nVal = $dName.Text.Trim()
        if ($nVal -eq "") {
            [System.Windows.Forms.MessageBox]::Show("Nama Aturan wajib diisi.", "Validasi", "OK", "Warning") | Out-Null
            return
        }
        $dirVal = switch ($dDir.SelectedIndex) {
            1 { "Outbound" }
            2 { "Inbound" }
            default { "Both" }
        }
        $protoVal = $dProto.SelectedItem.ToString()
        $portVal  = $dPort.Text.Trim()
        if ($portVal -eq "" -or $protoVal -eq "ICMPv4" -or $protoVal -eq "Any") { $portVal = "Any" }

        $ipVal = "LocalSubnet"
        switch ($dIpMode.SelectedIndex) {
            0 { $ipVal = "LocalSubnet" }
            1 { $ipVal = "Any" }
            2 { $ipVal = "127.0.0.1" }
            3 {
                # Jika user sudah mengetik IP di kotak input tapi lupa klik + Tambah, otomatis ikut dimasukkan
                if ($dIpInput.Text.Trim() -ne "") { & $addIpRowAction }
                $ipRows = @()
                foreach ($rowIt in $dIpTable.Items) {
                    if ($rowIt.Text.Trim() -ne "") { $ipRows += $rowIt.Text.Trim() }
                }
                if ($ipRows.Count -eq 0) {
                    [System.Windows.Forms.MessageBox]::Show("Tambahkan minimal 1 IP / Subnet ke tabel, atau pilih LocalSubnet / Any.", "Validasi IP", "OK", "Warning") | Out-Null
                    return
                }
                $ipVal = ($ipRows -join ", ")
            }
        }

        $outRes.Saved     = $true
        $outRes.Name      = $nVal
        $outRes.Direction = $dirVal
        $outRes.Protocol  = $protoVal
        $outRes.Port      = $portVal
        $outRes.RemoteIp  = $ipVal
        $outRes.Action    = $dAction.SelectedItem.ToString()
        $dlg.Close()
    })
    $bCn.Add_Click({ $dlg.Close() })

    [void]$dlg.ShowDialog($form)
    $dlg.Dispose()
    return $outRes
}

# Event tombol + dan - untuk tabel IP OpenSSH (1 kolom tanpa koma)
$btnSshSrcAdd.Add_Click({
    $val = $cmbSshSrcInput.Text.Trim()
    if ($val -eq "") { return }
    foreach ($ex in $lbSshSources.Items) {
        if (([string]$ex) -ieq $val) { return }
    }
    [void]$lbSshSources.Items.Add($val)
})
$btnSshSrcDel.Add_Click({
    if ($lbSshSources.SelectedIndex -ge 0) {
        $lbSshSources.Items.RemoveAt($lbSshSources.SelectedIndex)
    }
})

# Tambah aturan Firewall baru lewat jendela form (langsung tercentang Aktif)
$btnAddFwRule.Add_Click({
    $res = Show-FirewallRuleDialog -Title "Tambah Aturan Firewall Baru"
    if (-not $res.Saved) { return }

    $it = New-Object System.Windows.Forms.ListViewItem($res.Name)
    $it.Checked = $true
    $it.SubItems.Add($res.Direction) | Out-Null
    $it.SubItems.Add($res.Protocol) | Out-Null
    $it.SubItems.Add($res.Port) | Out-Null
    $it.SubItems.Add($res.RemoteIp) | Out-Null
    $it.SubItems.Add($res.Action) | Out-Null
    if ($res.Action -ieq "Block") { $it.ForeColor = [System.Drawing.Color]::DarkRed }
    $lvFwRules.Items.Add($it) | Out-Null
})

# Edit baris Firewall terpilih lewat jendela form
$btnUpdateFwRule.Add_Click({
    if ($lvFwRules.SelectedItems.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Pilih salah satu baris aturan Firewall pada tabel terlebih dahulu untuk diedit.", "Informasi", "OK", "Information") | Out-Null
        return
    }
    $sel = $lvFwRules.SelectedItems[0]
    $res = Show-FirewallRuleDialog `
        -Title ("Edit Aturan Firewall: " + $sel.SubItems[0].Text) `
        -InitName $sel.SubItems[0].Text `
        -InitDir $sel.SubItems[1].Text `
        -InitProto $sel.SubItems[2].Text `
        -InitPort $sel.SubItems[3].Text `
        -InitIp $sel.SubItems[4].Text `
        -InitAction $sel.SubItems[5].Text
    if (-not $res.Saved) { return }

    $sel.SubItems[0].Text = $res.Name
    $sel.SubItems[1].Text = $res.Direction
    $sel.SubItems[2].Text = $res.Protocol
    $sel.SubItems[3].Text = $res.Port
    $sel.SubItems[4].Text = $res.RemoteIp
    $sel.SubItems[5].Text = $res.Action
    if ($res.Action -ieq "Block") {
        $sel.ForeColor = [System.Drawing.Color]::DarkRed
    } else {
        $sel.ForeColor = [System.Drawing.Color]::Black
    }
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

# Terapkan Firewall & OpenSSH langsung dari Tab Firewall & SSH (otomatis simpan config.local.json + Backup Fail-Safe)
$btnApplyFwSsh.Add_Click({
    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        $partial = Sync-NetTabToConfig
        $isDry = $chkDryRun.Checked
        if (-not $isDry) {
            try { Save-LocalConfigOverride -BaseConfigPath $script:GuiConfigPath -PartialOverride $partial | Out-Null } catch {}
            $snap = New-SystemBackupSnapshot -Reason "Sebelum Terapkan Firewall & OpenSSH" -Callback $script:GuiLogCallback
            if (-not $snap.Success) {
                [System.Windows.Forms.MessageBox]::Show("FAIL-SAFE: Backup gagal dibuat, perubahan Firewall & OpenSSH dibatalkan.", "Backup Gagal", "OK", "Error") | Out-Null
                return
            }
        }
        Invoke-FirewallHardening -Config $script:Config -DryRun:$isDry -Callback $script:GuiLogCallback
        $fallbackAdm = "Service"
        if ($null -ne $script:Config.admin_account -and $null -ne $script:Config.admin_account.username) {
            $fallbackAdm = $script:Config.admin_account.username
        }
        Set-SshServerPolicy -SshConfig $script:Config.openssh_server -FallbackAdminUser $fallbackAdm -DryRun:$isDry -LogCallback $script:GuiLogCallback | Out-Null
        Refresh-SnapshotsDropdown
        Update-DashboardStatus
    } finally {
        Set-ButtonsEnabled $true
    }
})

# Nonaktifkan OpenSSH saja dari Tab Firewall & SSH
$btnDisableSsh.Add_Click({
    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        $isDry = $chkDryRun.Checked
        if (-not $isDry) {
            $snap = New-SystemBackupSnapshot -Reason "Sebelum Nonaktifkan OpenSSH" -Callback $script:GuiLogCallback
            if (-not $snap.Success) { return }
        }
        Disable-SshServerPolicy -DryRun:$isDry -LogCallback $script:GuiLogCallback | Out-Null
        Refresh-SnapshotsDropdown
        Update-DashboardStatus
    } finally {
        Set-ButtonsEnabled $true
    }
})

# Terapkan Kebijakan Browser (Strict Whitelist-Only + otomatis simpan config.local.json + Backup Snapshot Fail-Safe)
$btnApplyChrome.Add_Click({
    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        $isDry = $chkDryRun.Checked
        $listMode = if ($cmbListApplyMode.SelectedIndex -eq 1) { "Replace" } else { "Merge" }
        if ($txtChromeUrlInput.Text.Trim() -ne "") { & $addChromeUrlAction }
        if ($txtChromeExtInput.Text.Trim() -ne "") { & $addChromeExtAction }
        $allowLines = Get-SingleColListViewValues -ListViewCtrl $lvChromeAllow
        $extLines   = Get-SingleColListViewValues -ListViewCtrl $lvChromeExtAllow
        $script:Config.chrome_policy.mode                = "whitelist_only"
        $script:Config.chrome_policy.url_allowlist       = $allowLines
        $script:Config.chrome_policy.extension_allowlist = $extLines

        if (-not $isDry) {
            try {
                $partialChr = [PSCustomObject]@{
                    chrome_policy = [PSCustomObject]@{
                        mode                = "whitelist_only"
                        url_allowlist       = @($allowLines)
                        extension_allowlist = @($extLines)
                    }
                }
                Save-LocalConfigOverride -BaseConfigPath $script:GuiConfigPath -PartialOverride $partialChr | Out-Null
            } catch {}
            $snap = New-SystemBackupSnapshot -Reason ("Kebijakan Browser Whitelist-Only (" + $listMode + ")") -Callback $script:GuiLogCallback
            if (-not $snap.Success) {
                [System.Windows.Forms.MessageBox]::Show("FAIL-SAFE: Backup gagal dibuat, perubahan Browser dibatalkan.", "Backup Gagal", "OK", "Error") | Out-Null
                return
            }
        }

        Set-ChromePolicy -ChromeConfig $script:Config.chrome_policy -ApplyMode $listMode -DryRun:$isDry -LogCallback $script:GuiLogCallback | Out-Null
        Refresh-SnapshotsDropdown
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
        $isDry = $chkDryRun.Checked
        if (-not $isDry) {
            $snap = New-SystemBackupSnapshot -Reason "Sebelum Hapus Kebijakan Browser" -Callback $script:GuiLogCallback
            if (-not $snap.Success) { return }
        }
        Reset-ChromePolicy -DryRun:$isDry -LogCallback $script:GuiLogCallback | Out-Null
        Refresh-SnapshotsDropdown
        Update-DashboardStatus
    } finally {
        Set-ButtonsEnabled $true
    }
})

# Event Auto Live Scan setiap kali Tab 'Optimasi & Utility' dibuka (nol perlu klik tombol Scan!)
$tabs.Add_SelectedIndexChanged({
    if ($tabs.SelectedTab -eq $tabUtility) {
        Sync-UtilityTabFromLiveState
    }
})

$btnUtilCheckAll.Add_Click({
    $chkUtilAnim.Checked    = $true
    $chkUtilSearch.Checked  = $true
    $chkUtilNews.Checked    = $true
    $chkUtilBing.Checked    = $true
    $chkUtilTips.Checked    = $true
    $chkUtilGame.Checked    = $true
    $chkUtilPrinter.Checked = $true
})

$btnUtilUncheckAll.Add_Click({
    $chkUtilAnim.Checked    = $false
    $chkUtilSearch.Checked  = $false
    $chkUtilNews.Checked    = $false
    $chkUtilBing.Checked    = $false
    $chkUtilTips.Checked    = $false
    $chkUtilGame.Checked    = $false
    $chkUtilPrinter.Checked = $false
})

$btnUtilApply.Add_Click({
    $isDry = $chkDryRun.Checked
    $tabs.SelectedTab = $tabLogs
    Set-ButtonsEnabled $false
    try {
        if (-not $isDry) {
            $snap = New-SystemBackupSnapshot -Reason "Sebelum Terapkan Optimasi & Utility" -Callback $script:GuiLogCallback
            if (-not $snap.Success) {
                [System.Windows.Forms.MessageBox]::Show("FAIL-SAFE: Backup gagal dibuat, perubahan Optimasi dibatalkan.", "Backup Gagal", "OK", "Error") | Out-Null
                return
            }
        }
        $ok = Set-UtilityTweaks `
            -DisableAnimations:$chkUtilAnim.Checked `
            -HideTaskbarSearch:$chkUtilSearch.Checked `
            -DisableNewsWidgets:$chkUtilNews.Checked `
            -DisableBingSearch:$chkUtilBing.Checked `
            -DisableTipsAds:$chkUtilTips.Checked `
            -DisableGameBarDvr:$chkUtilGame.Checked `
            -OptimizeNetworkPrinters:$chkUtilPrinter.Checked `
            -RestartExplorer:$chkUtilRestartExp.Checked `
            -DryRun:$isDry `
            -Callback $script:GuiLogCallback

        Sync-UtilityTabFromLiveState
        Refresh-SnapshotsDropdown
        if ($ok) {
            [System.Windows.Forms.MessageBox]::Show("Optimasi & Utility selesai diterapkan ke Service dan seluruh akun Operator!", "Optimasi Selesai", "OK", "Information") | Out-Null
        }
    } finally {
        Set-ButtonsEnabled $true
    }
})

# ==============================================================================
# LAYOUT RESPONSIF (RESIZABLE & MAXIMIZE - LEGA DI LAYAR BESAR MAUPUN LAPTOP)
# ==============================================================================
$aTLR  = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
$aTBLR = $aTLR -bor [System.Windows.Forms.AnchorStyles]::Bottom
$aTR   = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Right
$aTBR  = $aTR -bor [System.Windows.Forms.AnchorStyles]::Bottom
$aBLR  = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right
$aBL   = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left

# Header, Status & TabControl utama
$pnlHeader.Anchor       = $aTLR
$lblDeviceId.Anchor     = $aTR
$btnCopyDeviceId.Anchor = $aTR
$btnCheckUpdate.Anchor  = $aTR
$grpStatus.Anchor       = $aTLR
$tabs.Anchor            = $aTBLR

# Tab 1: Hardening Utama
$grpModules.Anchor      = $aTLR
$chkOperator.Anchor     = $aTLR
$chkUac.Anchor          = $aTLR
$chkRansomware.Anchor   = $aTLR
$chkOffice.Anchor       = $aTLR
$chkDefender.Anchor     = $aTLR
$chkFirewall.Anchor     = $aTLR
$chkChrome.Anchor       = $aTLR
$chkSsh.Anchor          = $aTLR
$cmbUsbModeMain.Anchor  = $aTR
$lblNoteMain.Anchor     = $aTLR

# Tab 2: Manajemen User
$lvUsers.Anchor         = $aTBLR
$grpUserActions.Anchor  = $aBLR

# Tab 3: USB & Chrome (Tabel 1 Kolom + Responsif)
$grpUsbQuick.Anchor       = $aTLR
$lblUsbLiveBadge.Anchor   = $aTR
$btnApplyUsb.Anchor       = $aTR
$grpChromeQuick.Anchor    = $aTBLR
$txtChromeUrlInput.Anchor = $aTLR
$btnChromeUrlAdd.Anchor   = $aTR
$btnChromeUrlDel.Anchor   = $aTR
$lvChromeAllow.Anchor     = $aTBLR
$lblExtAllow.Anchor       = $aTR
$txtChromeExtInput.Anchor = $aTR
$btnChromeExtAdd.Anchor   = $aTR
$btnChromeExtDel.Anchor   = $aTR
$lvChromeExtAllow.Anchor  = $aTBR
$btnSaveChrome.Anchor     = $aBL
$btnApplyChrome.Anchor    = $aBL
$btnRevertChrome.Anchor   = $aBL
$btnPullChromeLive.Anchor = $aBL

# Tab 4: Firewall & SSH
$grpCustomFw.Anchor     = $aTBLR
$lvFwRules.Anchor       = $aTBLR
$btnAddFwRule.Anchor    = $aBL
$btnUpdateFwRule.Anchor = $aBL
$btnDelFwRule.Anchor    = $aBL
$lblFwHint.Anchor       = $aBLR
$grpSshEditor.Anchor    = $aBLR
$txtSshKeys.Anchor      = $aTLR
$btnSaveNetLocal.Anchor = $aBL
$btnApplyFwSsh.Anchor   = $aBL
$btnDisableSsh.Anchor   = $aBL

# Tab 5: Whitelist App
$lvApps.Anchor               = $aTBLR
$grpAddApp.Anchor            = $aBLR
$txtAppPath.Anchor           = $aTLR
$btnBrowseApp.Anchor         = $aTR
$btnAddApp.Anchor            = $aTR
$btnDelApp.Anchor            = $aTR
$btnSaveAppsLocal.Anchor     = $aBL
$btnApplyWhitelistNow.Anchor = $aBL
$btnEditLocalConfig.Anchor   = $aBL
$btnEditConfig.Anchor        = $aBL
$btnReloadConfig.Anchor      = $aBL

# Tab 6: Optimasi & Utility
$lblUtilLiveBanner.Anchor = $aTLR
$grpUtilTweaks.Anchor     = $aTLR
$chkUtilAnim.Anchor       = $aTLR
$chkUtilSearch.Anchor     = $aTLR
$chkUtilNews.Anchor       = $aTLR
$chkUtilBing.Anchor       = $aTLR
$chkUtilTips.Anchor       = $aTLR
$chkUtilGame.Anchor       = $aTLR
$chkUtilPrinter.Anchor    = $aTLR
$chkUtilRestartExp.Anchor = $aTLR
$lblUtilHint.Anchor       = $aTLR

# Tab 7: Backup & Rollback
$grpSnapPrimary.Anchor  = $aTLR
$cmbSnapshots.Anchor    = $aTLR
$btnRefreshSnaps.Anchor = $aTR
$grpResetFactory.Anchor = $aTLR

# Tab 7: Log Eksekusi
$rtbLog.Anchor            = $aTBLR
$btnClearLog.Anchor       = $aBL
$btnOpenLogFolder2.Anchor = $aBL

# Catatan: ClientSize (1080x740) sudah diatur sejak awal sebelum kontrol ditambahkan
# agar TabPage yang belum dibuka tidak mengalami pergeseran Anchor Bottom sebelum ShowDialog().

# ==============================================================================
# DIALOG DETEKSI UPDATE & CHANGELOG OTOMATIS (DARI GITHUB PUBLIC REPO)
# ==============================================================================
function Show-UpdateInfoDialog {
    param([PSObject]$UpdateRes)

    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Size = New-Object System.Drawing.Size(580, 460)
    $dlg.StartPosition = "CenterParent"
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    $dlg.BackColor = [System.Drawing.Color]::White; $dlg.Font = $fontNormal

    $lblHead = New-Object System.Windows.Forms.Label
    $lblHead.Font = New-Object System.Drawing.Font("Segoe UI", 11, [System.Drawing.FontStyle]::Bold)
    $lblHead.Location = New-Object System.Drawing.Point(18, 14)
    $lblHead.Size = New-Object System.Drawing.Size(530, 26)
    $dlg.Controls.Add($lblHead)

    $lblSub = New-Object System.Windows.Forms.Label
    $lblSub.Font = $fontNormal
    $lblSub.Location = New-Object System.Drawing.Point(18, 44)
    $lblSub.Size = New-Object System.Drawing.Size(530, 44)
    $dlg.Controls.Add($lblSub)

    if ($UpdateRes.Status -eq "UpdateAvailable") {
        $dlg.Text = "Pembaruan Toolkit Tersedia (v$($UpdateRes.RemoteVersion))"
        $lblHead.Text = "Versi Baru Tersedia: v$($UpdateRes.RemoteVersion) (Anda memakai v$($UpdateRes.LocalVersion))"
        $lblHead.ForeColor = [System.Drawing.Color]::FromArgb(180, 83, 9)
        $relTag = if ($UpdateRes.ReleasedAt -ne "") { " (Rilis: $($UpdateRes.ReleasedAt))" } else { "" }
        $lblSub.Text = "Terdapat versi lebih baru di GitHub$relTag. Disarankan mengunduh paket ZIP terbaru secara manual agar config.local.json, logs\, dan backups\ lokal tetap aman."
    } elseif ($UpdateRes.Status -eq "Offline") {
        $dlg.Text = "Tidak Terhubung ke Internet - Cek Update Manual"
        $lblHead.Text = "Komputer Tidak Terhubung ke Internet (Versi Lokal: v$($UpdateRes.LocalVersion))"
        $lblHead.ForeColor = [System.Drawing.Color]::FromArgb(180, 83, 9)
        $lblSub.Text = "Tidak dapat menghubungi GitHub (PC offline atau akses dibatasi). Silakan cek manual ketersediaan versi software terbaru lewat laptop IT menggunakan link di bawah ini."
    } else {
        $dlg.Text = "Toolkit Sudah Versi Terbaru (v$($UpdateRes.LocalVersion))"
        $lblHead.Text = "Anda Sudah Menggunakan Versi Terbaru (v$($UpdateRes.LocalVersion))"
        $lblHead.ForeColor = [System.Drawing.Color]::DarkGreen
        $relTag = if ($UpdateRes.ReleasedAt -ne "") { "Rilis: $($UpdateRes.ReleasedAt). " } else { "" }
        $lblSub.Text = "${relTag}Tidak ada pembaruan baru di repo GitHub saat ini. Berikut ringkasan perubahan (Changelog) versi ini:"
    }

    $lblCl = New-Object System.Windows.Forms.Label
    $lblCl.Text = if ($UpdateRes.Status -eq "UpdateAvailable") { "Changelog / Pembaruan Penting di v$($UpdateRes.RemoteVersion):" } else { "Changelog Versi Saat Ini (v$($UpdateRes.LocalVersion)):" }
    $lblCl.Font = $fontBold
    $lblCl.Location = New-Object System.Drawing.Point(18, 94)
    $lblCl.Size = New-Object System.Drawing.Size(530, 20)
    $dlg.Controls.Add($lblCl)

    $txtCl = New-Object System.Windows.Forms.TextBox
    $txtCl.Multiline = $true
    $txtCl.ReadOnly = $true
    $txtCl.ScrollBars = "Vertical"
    $txtCl.BackColor = [System.Drawing.Color]::FromArgb(248, 250, 252)
    $txtCl.Font = $fontNormal
    $txtCl.Location = New-Object System.Drawing.Point(18, 116)
    $txtCl.Size = New-Object System.Drawing.Size(530, 166)
    if ($null -ne $UpdateRes.Highlights -and $UpdateRes.Highlights.Count -gt 0) {
        $bulletLines = @($UpdateRes.Highlights | ForEach-Object { "- " + ([string]$_) })
        $txtCl.Text = ($bulletLines -join "`r`n`r`n")
    } else {
        $txtCl.Text = "(Lihat daftar perubahan lengkap di file CHANGELOG.md pada repository GitHub.)"
    }
    $dlg.Controls.Add($txtCl)

    $lblZip = New-Object System.Windows.Forms.Label
    $lblZip.Text = "Link Unduh Manual Paket ZIP Terbaru:"
    $lblZip.Font = $fontBold
    $lblZip.Location = New-Object System.Drawing.Point(18, 294)
    $lblZip.Size = New-Object System.Drawing.Size(530, 18)
    $dlg.Controls.Add($lblZip)

    $txtZipUrl = New-Object System.Windows.Forms.TextBox
    $txtZipUrl.ReadOnly = $true
    $txtZipUrl.Font = $fontMono
    $txtZipUrl.Text = $UpdateRes.DownloadZipUrl
    $txtZipUrl.Location = New-Object System.Drawing.Point(18, 314)
    $txtZipUrl.Size = New-Object System.Drawing.Size(530, 24)
    $dlg.Controls.Add($txtZipUrl)

    $bDl = New-Object System.Windows.Forms.Button; $bDl.Text = "Unduh ZIP (Browser)"; $bDl.Font = $fontBold; $bDl.BackColor = $colorPrimary; $bDl.ForeColor = [System.Drawing.Color]::White; $bDl.FlatStyle = "Flat"; $bDl.Location = New-Object System.Drawing.Point(18, 356); $bDl.Size = New-Object System.Drawing.Size(156, 36); $dlg.Controls.Add($bDl)
    $bCl = New-Object System.Windows.Forms.Button; $bCl.Text = "Buka CHANGELOG"; $bCl.BackColor = [System.Drawing.Color]::FromArgb(3, 105, 161); $bCl.ForeColor = [System.Drawing.Color]::White; $bCl.FlatStyle = "Flat"; $bCl.Location = New-Object System.Drawing.Point(182, 356); $bCl.Size = New-Object System.Drawing.Size(134, 36); $dlg.Controls.Add($bCl)
    $bCp = New-Object System.Windows.Forms.Button; $bCp.Text = "Salin Link ZIP"; $bCp.BackColor = $colorSecondary; $bCp.ForeColor = [System.Drawing.Color]::White; $bCp.FlatStyle = "Flat"; $bCp.Location = New-Object System.Drawing.Point(324, 356); $bCp.Size = New-Object System.Drawing.Size(118, 36); $dlg.Controls.Add($bCp)
    $bOk = New-Object System.Windows.Forms.Button; $bOk.Text = "Tutup"; $bOk.BackColor = $colorSecondary; $bOk.ForeColor = [System.Drawing.Color]::White; $bOk.FlatStyle = "Flat"; $bOk.Location = New-Object System.Drawing.Point(450, 356); $bOk.Size = New-Object System.Drawing.Size(98, 36); $dlg.Controls.Add($bOk)

    $bDl.Add_Click({
        try { Start-Process $UpdateRes.DownloadZipUrl } catch {
            [System.Windows.Forms.MessageBox]::Show("Gagal membuka browser. Silakan salin link ZIP secara manual.", "Info", "OK", "Information") | Out-Null
        }
    })
    $bCl.Add_Click({
        try { Start-Process $UpdateRes.ChangelogUrl } catch {
            $localCl = Join-Path $script:GuiToolkitRoot "CHANGELOG.md"
            if (Test-Path $localCl) { Start-Process notepad.exe $localCl }
        }
    })
    $bCp.Add_Click({
        try {
            [System.Windows.Forms.Clipboard]::SetText($UpdateRes.DownloadZipUrl)
            $bCp.Text = "Tersalin!"
        } catch {}
    })
    $bOk.Add_Click({ $dlg.Close() })
    $dlg.CancelButton = $bOk

    [void]$dlg.ShowDialog($form)
    $dlg.Dispose()
}

function Invoke-GuiUpdateCheck {
    param([switch]$SilentIfUpToDate)

    $btnCheckUpdate.Text = "Mengecek..."
    $btnCheckUpdate.Enabled = $false
    [System.Windows.Forms.Application]::DoEvents()

    $res = Test-ToolkitUpdateAvailable -TimeoutSec 3
    $btnCheckUpdate.Enabled = $true

    if ($res.Status -eq "UpdateAvailable") {
        $btnCheckUpdate.Text = "Update v$($res.RemoteVersion)!"
        $btnCheckUpdate.BackColor = $colorWarning
        $btnCheckUpdate.ForeColor = [System.Drawing.Color]::White
        & $script:GuiLogCallback "UPDATE TERSEDIA: v$($res.RemoteVersion) (lokal v$($res.LocalVersion)). Unduh ZIP: $($res.DownloadZipUrl)" "WARN"
        Show-UpdateInfoDialog -UpdateRes $res
    } elseif ($res.Status -eq "Offline") {
        $btnCheckUpdate.Text = "Update: Offline"
        $btnCheckUpdate.BackColor = [System.Drawing.Color]::FromArgb(120, 53, 15)
        $btnCheckUpdate.ForeColor = [System.Drawing.Color]::White
        & $script:GuiLogCallback "Cek update dilewati (komputer tidak terhubung internet / GitHub tidak terjangkau). Cek manual: $($res.RepoUrl)" "WARN"
        Show-UpdateInfoDialog -UpdateRes $res
    } else {
        $btnCheckUpdate.Text = "v$($res.LocalVersion) (Terbaru)"
        $btnCheckUpdate.BackColor = [System.Drawing.Color]::FromArgb(15, 118, 110)
        $btnCheckUpdate.ForeColor = [System.Drawing.Color]::White
        & $script:GuiLogCallback "Versi toolkit sudah terbaru (v$($res.LocalVersion))." "OK"
        if (-not $SilentIfUpToDate) {
            Show-UpdateInfoDialog -UpdateRes $res
        }
    }
}

$btnCheckUpdate.Add_Click({
    Invoke-GuiUpdateCheck
})

# Jalankan deteksi update otomatis segera setelah jendela tampil (agar GUI tetap langsung terbuka tanpa freeze)
$form.Add_Shown({
    [System.Windows.Forms.Application]::DoEvents()
    Invoke-GuiUpdateCheck -SilentIfUpToDate
})

# ==============================================================================
# MUAT DATA AWAL (LIVE STATE 2-ARAH) & TAMPILKAN FORM
# ==============================================================================
Populate-GuiFromConfig
Sync-GuiFromLiveState
Update-DashboardStatus
& $script:GuiLogCallback "Toolkit v2.2.3 siap. Role Service & Operator aktif: Service bebas install .exe/.msi & browsing 100%, Chrome/Edge Whitelist-Only khusus Operator." "INFO"

[void]$form.ShowDialog()
