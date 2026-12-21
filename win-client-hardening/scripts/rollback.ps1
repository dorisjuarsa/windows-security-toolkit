<#
.SYNOPSIS
    Engine Pemulihan (Safe Rollback) untuk Windows 10/11 Client Security Hardening Toolkit.
.DESCRIPTION
    Mengembalikan seluruh pengaturan keamanan yang diterapkan oleh apply_hardening.ps1
    ke kondisi default Windows secara aman:
      - Mengaktifkan kembali Windows Script Host (WSH)
      - Mengaktifkan kembali USB Storage (USBSTOR = 3, hapus WriteProtect & RemovableStorageDevices)
      - Menghapus seluruh kebijakan Google Chrome (HKLM:\SOFTWARE\Policies\Google\Chrome)
      - Mengembalikan UAC ke standar default Windows 10/11
      - Menghapus kebijakan Windows Installer (DisableMSI / AlwaysInstallElevated)
      - Menghapus kebijakan AutoRun, LLMNR, dan Office 2021 security policies
      - Menonaktifkan Defender Controlled Folder Access & menghapus whitelist/ASR buatan toolkit
      - Menghapus HANYA aturan Firewall di grup 'WinClientHardening' (Firewall bawaan tetap aman)
      - Mengembalikan PowerShell ExecutionPolicy LocalMachine ke Undefined (default)
      - TIDAK menghapus akun Operator secara otomatis agar data dokumen user tetap aman
        (gunakan -RemoveOperatorAccount jika benar-benar ingin menghapus akun Operator).
.EXAMPLE
    .\rollback.ps1
    .\rollback.ps1 -DryRun
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("Auto", "Snapshot", "FactoryReset")]
    [string]$Mode = "Auto",

    [Parameter(Mandatory = $false)]
    [string]$SnapshotPath = "",

    [Parameter(Mandatory = $false)]
    [string]$ConfigPath = "",

    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [switch]$RemoveOperatorAccount,

    [Parameter(Mandatory = $false)]
    [scriptblock]$LogCallback = $null
)

# ==============================================================================
# SIMPAN PARAMETER CLI SEBELUM DOT-SOURCE MODUL PENDAMPING
# (Mencegah param() default di modul anak menimpa $ConfigPath / $DryRun)
# ==============================================================================
$script:RollbackCliMode                  = $Mode
$script:RollbackCliSnapshotPath          = $SnapshotPath
$script:RollbackCliConfigPath            = $ConfigPath
$script:RollbackCliDryRun                = $DryRun.IsPresent
$script:RollbackCliRemoveOperatorAccount = $RemoveOperatorAccount.IsPresent
$script:RollbackCliLogCallback           = $LogCallback

# ==============================================================================
# INISIALISASI PATH & MUAT MODUL PENDAMPING
# ==============================================================================
$script:ToolkitRoot   = Split-Path -Parent $PSScriptRoot
$script:LogsDir       = Join-Path $script:ToolkitRoot "logs"
$script:FirewallGroup = "WinClientHardening"
$script:RollbackLog   = ""

if (-not (Test-Path $script:LogsDir)) {
    New-Item -Path $script:LogsDir -ItemType Directory -Force | Out-Null
}

$usbScriptPath      = Join-Path $PSScriptRoot "usb_control.ps1"
$chromeScriptPath   = Join-Path $PSScriptRoot "chrome_policy.ps1"
$sshScriptPath      = Join-Path $PSScriptRoot "ssh_control.ps1"
$snapshotScriptPath = Join-Path $PSScriptRoot "snapshot_manager.ps1"

if (Test-Path $usbScriptPath)      { . $usbScriptPath }
if (Test-Path $chromeScriptPath)   { . $chromeScriptPath }
if (Test-Path $sshScriptPath)      { . $sshScriptPath }
if (Test-Path $snapshotScriptPath) { . $snapshotScriptPath }

# ==============================================================================
# FUNGSI LOGGING ROLLBACK
# ==============================================================================
function Initialize-RollbackLogFile {
    $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $script:RollbackLog = Join-Path $script:LogsDir ("rollback_{0}.log" -f $stamp)
    $header = "=== Windows Client Security Hardening ROLLBACK Log ($stamp) ==="
    [System.IO.File]::WriteAllText($script:RollbackLog, $header + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
    return $script:RollbackLog
}

function Write-RollbackLog {
    param(
        [string]$Message,
        [ValidateSet("INFO", "OK", "WARN", "ERROR", "SIMULASI", "SECTION")]
        [string]$Level = "INFO",
        [scriptblock]$Callback = $null
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    if ($Level -eq "SECTION") {
        $line  = "[$timestamp] ======================================================================"
        $line2 = "[$timestamp] [SECTION ] >>> $Message"
        if ($script:RollbackLog -ne "") {
            [System.IO.File]::AppendAllText($script:RollbackLog, $line + "`r`n" + $line2 + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
        }
        if ($null -ne $Callback) {
            & $Callback $line "INFO"
            & $Callback $line2 "SECTION"
        } else {
            Write-Host $line -ForegroundColor DarkYellow
            Write-Host $line2 -ForegroundColor Yellow
        }
        return
    }

    $lvlTag    = $Level.PadRight(8)
    $formatted = "[$timestamp] [$lvlTag] $Message"
    if ($script:RollbackLog -ne "") {
        [System.IO.File]::AppendAllText($script:RollbackLog, $formatted + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
    }

    if ($null -ne $Callback) {
        & $Callback $formatted $Level
    } else {
        $color = "Gray"
        switch ($Level) {
            "OK"       { $color = "Green" }
            "WARN"     { $color = "Yellow" }
            "ERROR"    { $color = "Red" }
            "SIMULASI" { $color = "Cyan" }
            default    { $color = "White" }
        }
        Write-Host $formatted -ForegroundColor $color
    }
}

function Test-RollbackIsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

# ==============================================================================
# FUNGSI PEMULIHAN EXACT RESTORE DARI SNAPSHOT BACKUP (OPSI UTAMA v2.0)
# ==============================================================================
function Invoke-SnapshotRollback {
    param(
        [string]$TargetSnapshotPath = "",
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    $logFile = Initialize-RollbackLogFile
    Write-RollbackLog "Memulai Pemulihan Exact Restore dari Backup Snapshot" "SECTION" $Callback
    Write-RollbackLog "File Log Rollback: $logFile" "INFO" $Callback

    if (-not $DryRun -and -not (Test-RollbackIsAdmin)) {
        Write-RollbackLog "DITOLAK: Rollback wajib dijalankan sebagai Administrator." "ERROR" $Callback
        return $false
    }

    if ($TargetSnapshotPath -eq "") {
        $snaps = Get-AvailableBackupSnapshots
        if ($snaps.Count -eq 0) {
            Write-RollbackLog "Tidak ditemukan folder snapshot di backups\. Gunakan opsi Reset Total ke Default Windows bila perlu." "ERROR" $Callback
            return $false
        }
        $TargetSnapshotPath = $snaps[0].BackupPath
    }

    $script:ActiveSnapRbCallback = $Callback
    $bridge = { param($msg, $lvl) Write-RollbackLog -Message $msg -Level $lvl -Callback $script:ActiveSnapRbCallback }
    $ok = Restore-SystemBackupSnapshot -BackupPath $TargetSnapshotPath -DryRun:$DryRun -Callback $bridge
    if ($ok) {
        Write-RollbackLog "Pemulihan Snapshot SELESAI! Disarankan Restart komputer agar layanan pulih penuh. Log: $logFile" "OK" $Callback
    }
    return $ok
}

# ==============================================================================
# FUNGSI UTAMA ROLLBACK KE DEFAULT WINDOWS (OPSI CADANGAN / FACTORY RESET)
# ==============================================================================
function Invoke-HardeningRollback {
    param(
        [string]$ConfigFilePath = "",
        [switch]$DryRun,
        [switch]$RemoveOperatorAccount,
        [scriptblock]$Callback = $null
    )

    $logFile = Initialize-RollbackLogFile
    Write-RollbackLog "Memulai Proses Safe Rollback ke Pengaturan Default Windows" "SECTION" $Callback
    Write-RollbackLog "File Log Rollback: $logFile" "INFO" $Callback

    if ($DryRun) {
        Write-RollbackLog "MODE SIMULASI (DRY-RUN) AKTIF - Tidak ada perubahan yang ditulis ke sistem!" "SIMULASI" $Callback
    }

    if (-not $DryRun -and -not (Test-RollbackIsAdmin)) {
        Write-RollbackLog "DITOLAK: Rollback wajib dijalankan sebagai Administrator." "ERROR" $Callback
        return $false
    }

    # Muat config.json + override config.local.json bila tersedia (untuk daftar whitelist CFA & nama akun)
    $config = $null
    if ($ConfigFilePath -ne "" -and (Test-Path $ConfigFilePath)) {
        try {
            if (Get-Command Get-HardeningConfig -ErrorAction SilentlyContinue) {
                $config = Get-HardeningConfig -Path $ConfigFilePath
            } else {
                $config = (Get-Content -Path $ConfigFilePath -Raw -Encoding UTF8) | ConvertFrom-Json
                $localCfgPath = Join-Path (Split-Path -Parent $ConfigFilePath) "config.local.json"
                if (Test-Path $localCfgPath) {
                    $localRaw = Get-Content -Path $localCfgPath -Raw -Encoding UTF8
                    if (-not [string]::IsNullOrWhiteSpace($localRaw)) {
                        $localObj = $localRaw | ConvertFrom-Json
                        foreach ($p in $localObj.PSObject.Properties) {
                            $config | Add-Member -MemberType NoteProperty -Name $p.Name -Value $p.Value -Force
                        }
                    }
                }
            }
        } catch {
            Write-RollbackLog "Config tidak dapat dibaca, rollback tetap dilanjutkan dengan nilai default." "WARN" $Callback
        }
    }

    # 1. Rollback USB Storage -> Enable
    $script:ActiveRollbackCallback = $Callback
    Write-RollbackLog "1. Memulihkan Kebijakan USB Storage" "SECTION" $Callback
    $usbBridge = { param($msg, $lvl) Write-RollbackLog -Message $msg -Level $lvl -Callback $script:ActiveRollbackCallback }
    Set-UsbStoragePolicy -Mode "Enable" -DryRun:$DryRun -LogCallback $usbBridge | Out-Null

    # 2. Rollback Google Chrome Policy
    Write-RollbackLog "2. Menghapus Kebijakan Google Chrome" "SECTION" $Callback
    $chromeBridge = { param($msg, $lvl) Write-RollbackLog -Message $msg -Level $lvl -Callback $script:ActiveRollbackCallback }
    Reset-ChromePolicy -DryRun:$DryRun -LogCallback $chromeBridge | Out-Null

    # 3. Rollback WSH (Windows Script Host)
    Write-RollbackLog "3. Memulihkan Windows Script Host (WSH) & Proteksi Registry" "SECTION" $Callback
    $wshPath = "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings"
    if ($DryRun) {
        Write-RollbackLog "[SIMULASI] Set $wshPath\Enabled = 1 (Aktifkan kembali WSH)" "SIMULASI" $Callback
    } else {
        if (Test-Path $wshPath) {
            Set-ItemProperty -Path $wshPath -Name "Enabled" -Value 1 -Type DWord -Force
        }
        Write-RollbackLog "Windows Script Host (WSH) dikembalikan ke aktif (Enabled=1)." "OK" $Callback
    }

    # Rollback AutoRun & LLMNR & HideFileExt
    $expPol = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
    $dnsPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
    $advPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"

    if ($DryRun) {
        Write-RollbackLog "[SIMULASI] Hapus NoDriveTypeAutoRun, NoAutorun, EnableMulticast, dan kembalikan HideFileExt=1" "SIMULASI" $Callback
    } else {
        if (Test-Path $expPol) {
            Remove-ItemProperty -Path $expPol -Name "NoDriveTypeAutoRun" -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $expPol -Name "NoAutorun"          -ErrorAction SilentlyContinue
        }
        if (Test-Path $dnsPol) {
            Remove-ItemProperty -Path $dnsPol -Name "EnableMulticast" -ErrorAction SilentlyContinue
        }
        if (Test-Path $advPath) {
            Set-ItemProperty -Path $advPath -Name "HideFileExt" -Value 1 -Type DWord -Force
        }
        Write-RollbackLog "Kebijakan AutoRun, LLMNR, dan tampilan ekstensi file dikembalikan ke default." "OK" $Callback
    }

    # Rollback SRP (Software Restriction Policies folder Downloads/Desktop/AppData/Temp)
    $srpRoot  = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers"
    $srpPaths = Join-Path $srpRoot "0\Paths"
    if ($DryRun) {
        Write-RollbackLog "[SIMULASI] Hapus aturan SRP (blokir .exe Downloads/AppData) & kembalikan Auto Screen Lock + NTFS ACL folder toolkit" "SIMULASI" $Callback
    } else {
        if (Test-Path $srpPaths) {
            Get-ChildItem -Path $srpPaths -ErrorAction SilentlyContinue | ForEach-Object {
                $desc = (Get-ItemProperty -Path $_.PSPath -Name "Description" -ErrorAction SilentlyContinue).Description
                if ($_.PSChildName -like "{b1000001-*" -or $_.PSChildName -like "{b2000000-*" -or ($null -ne $desc -and $desc -like "WCH:*")) {
                    Remove-Item -Path $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
        if (Test-Path $srpRoot) {
            Remove-ItemProperty -Path $srpRoot -Name "PolicyScope"         -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $srpRoot -Name "TransparentEnabled"  -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $srpRoot -Name "AuthenticodeEnabled" -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $srpRoot -Name "ExecutableTypes"     -ErrorAction SilentlyContinue
        }
        Write-RollbackLog "Kebijakan SRP (blokir .exe di Downloads/Desktop/AppData/Temp) dihapus." "OK" $Callback

        # Kembalikan NTFS ACL folder toolkit ke default inheritance Windows
        try {
            & icacls.exe $script:ToolkitRoot /inheritance:e | Out-Null
            & icacls.exe $script:ToolkitRoot /reset /T /C /Q | Out-Null
            Write-RollbackLog "Izin NTFS ACL folder toolkit '$script:ToolkitRoot' dikembalikan ke default." "OK" $Callback
        } catch {
            Write-RollbackLog "Peringatan saat mereset ACL folder toolkit: $($_.Exception.Message)" "WARN" $Callback
        }
    }

    # 4. Rollback UAC & Windows Installer Policy
    Write-RollbackLog "4. Memulihkan UAC & Windows Installer ke Default Windows" "SECTION" $Callback
    $uacPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    $msiHklm = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"
    $msiHkcu = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer"

    if ($DryRun) {
        Write-RollbackLog "[SIMULASI] Kembalikan UAC default (EnableLUA=1, Admin=5, User=3, SecureDesktop=1)" "SIMULASI" $Callback
        Write-RollbackLog "[SIMULASI] Hapus DisableMSI & AlwaysInstallElevated dari Policy Installer" "SIMULASI" $Callback
    } else {
        if (Test-Path $uacPath) {
            Set-ItemProperty -Path $uacPath -Name "EnableLUA"                  -Value 1 -Type DWord -Force
            Set-ItemProperty -Path $uacPath -Name "ConsentPromptBehaviorAdmin" -Value 5 -Type DWord -Force
            Set-ItemProperty -Path $uacPath -Name "ConsentPromptBehaviorUser"  -Value 3 -Type DWord -Force
            Set-ItemProperty -Path $uacPath -Name "PromptOnSecureDesktop"      -Value 1 -Type DWord -Force
            Remove-ItemProperty -Path $uacPath -Name "InactivityTimeoutSecs"   -ErrorAction SilentlyContinue
        }
        if (Test-Path $msiHklm) {
            Remove-ItemProperty -Path $msiHklm -Name "DisableMSI"            -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $msiHklm -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue
        }
        if (Test-Path $msiHkcu) {
            Remove-ItemProperty -Path $msiHkcu -Name "AlwaysInstallElevated" -ErrorAction SilentlyContinue
        }
        Write-RollbackLog "UAC, Auto Screen Lock, dan Windows Installer berhasil dikembalikan ke default Windows." "OK" $Callback
    }

    # 5. Rollback Kebijakan Macro Office 2021
    Write-RollbackLog "5. Menghapus Kebijakan Macro Microsoft Office 2021" "SECTION" $Callback
    $officeVer = "16.0"
    $officeApps = @("Word", "Excel", "PowerPoint")
    if ($null -ne $config -and $null -ne $config.office_2021_security) {
        if ($null -ne $config.office_2021_security.office_version) { $officeVer = $config.office_2021_security.office_version }
        if ($null -ne $config.office_2021_security.apps) { $officeApps = @($config.office_2021_security.apps) }
    }

    foreach ($app in $officeApps) {
        $paths = @(
            "HKLM:\SOFTWARE\Policies\Microsoft\Office\$officeVer\$app\Security",
            "HKCU:\Software\Policies\Microsoft\Office\$officeVer\$app\Security"
        )
        foreach ($p in $paths) {
            if (Test-Path $p) {
                if ($DryRun) {
                    Write-RollbackLog "[SIMULASI] Hapus kebijakan Office di $p" "SIMULASI" $Callback
                } else {
                    Remove-Item -Path $p -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    if (-not $DryRun) {
        Write-RollbackLog "Kebijakan Macro Office $officeVer dihapus dari Registry Policy." "OK" $Callback
    }

    # 6. Rollback Windows Defender Controlled Folder Access & ASR
    Write-RollbackLog "6. Memulihkan Windows Defender (CFA & ASR)" "SECTION" $Callback
    if (Get-Command Set-MpPreference -ErrorAction SilentlyContinue) {
        $winDefend = Get-Service -Name "WinDefend" -ErrorAction SilentlyContinue
        if ($null -ne $winDefend -and $winDefend.Status -eq "Running") {
            if ($DryRun) {
                Write-RollbackLog "[SIMULASI] Nonaktifkan Controlled Folder Access & hapus whitelist aplikasi/ASR buatan toolkit" "SIMULASI" $Callback
            } else {
                try {
                    Set-MpPreference -EnableControlledFolderAccess Disabled -ErrorAction SilentlyContinue
                    if ($null -ne $config -and $null -ne $config.whitelisted_apps) {
                        foreach ($app in $config.whitelisted_apps) {
                            foreach ($exePath in $app.paths) {
                                Remove-MpPreference -ControlledFolderAccessAllowedApplications $exePath -ErrorAction SilentlyContinue
                            }
                        }
                    }

                    # Hapus 4 aturan ASR yang ditambahkan toolkit (jika ada)
                    $asrGuids = @(
                        "D4F940AB-401B-4EFC-AADC-AD5F3C50688A",
                        "3B576869-A4EC-4529-8536-B80A7769E899",
                        "92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B",
                        "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2"
                    )
                    Remove-MpPreference -AttackSurfaceReductionRules_Ids $asrGuids -ErrorAction SilentlyContinue
                    Write-RollbackLog "Controlled Folder Access dinonaktifkan dan aturan ASR/whitelist toolkit dibersihkan." "OK" $Callback
                } catch {
                    Write-RollbackLog "Peringatan saat rollback Defender: $($_.Exception.Message)" "WARN" $Callback
                }
            }
        } else {
            Write-RollbackLog "Layanan Windows Defender tidak aktif, rollback Defender dilewati." "INFO" $Callback
        }
    }

    # 7. Rollback OpenSSH Server (bersihkan blok sshd_config, hentikan sshd, hapus rule Firewall SSH)
    Write-RollbackLog "7. Memulihkan OpenSSH Server" "SECTION" $Callback
    $sshBridge = { param($msg, $lvl) Write-RollbackLog -Message $msg -Level $lvl -Callback $script:ActiveRollbackCallback }
    Disable-SshServerPolicy -DryRun:$DryRun -LogCallback $sshBridge | Out-Null

    # 8. Rollback Windows Firewall (HAPUS HANYA aturan buatan toolkit)
    Write-RollbackLog "8. Menghapus Aturan Firewall Buatan Toolkit ('$script:FirewallGroup')" "SECTION" $Callback
    if ($DryRun) {
        Write-RollbackLog "[SIMULASI] Hapus semua Firewall Rule dalam grup '$script:FirewallGroup' (Firewall bawaan tetap aktif)" "SIMULASI" $Callback
    } else {
        try {
            $rules = Get-NetFirewallRule -Group $script:FirewallGroup -ErrorAction SilentlyContinue
            $count = 0
            if ($null -ne $rules) {
                $count = @($rules).Count
                $rules | Remove-NetFirewallRule -ErrorAction SilentlyContinue
            }
            Write-RollbackLog "Berhasil menghapus $count aturan Firewall grup '$script:FirewallGroup'. Firewall bawaan Windows tetap aktif." "OK" $Callback
        } catch {
            Write-RollbackLog "Peringatan saat menghapus aturan Firewall: $($_.Exception.Message)" "WARN" $Callback
        }
    }

    # 9. Rollback PowerShell ExecutionPolicy
    Write-RollbackLog "9. Memulihkan PowerShell ExecutionPolicy" "SECTION" $Callback
    if ($DryRun) {
        Write-RollbackLog "[SIMULASI] Set-ExecutionPolicy -ExecutionPolicy Undefined -Scope LocalMachine" "SIMULASI" $Callback
    } else {
        try {
            Set-ExecutionPolicy -ExecutionPolicy Undefined -Scope LocalMachine -Force -ErrorAction Stop
            Write-RollbackLog "PowerShell ExecutionPolicy LocalMachine dikembalikan ke default (Undefined)." "OK" $Callback
        } catch {
            Write-RollbackLog "ExecutionPolicy tidak diubah: $($_.Exception.Message)" "WARN" $Callback
        }
    }

    # 10. Catatan Akun Kantor (aman terhadap data user) & Bersihkan Kebijakan Semua Akun Operator
    Write-RollbackLog "10. Penanganan Akun Kantor (Service & Operator)" "SECTION" $Callback
    $admName = "Service"
    if ($null -ne $config -and $null -ne $config.admin_account -and $null -ne $config.admin_account.username) {
        $admName = $config.admin_account.username
    }
    $opName = "Operator"
    if ($null -ne $config -and $null -ne $config.operator_account -and $null -ne $config.operator_account.username) {
        $opName = $config.operator_account.username
    }

    Write-RollbackLog "Akun Service IT ('$admName') dan akun bawaan VM TIDAK dihapus otomatis demi keamanan akses." "INFO" $Callback

    # Bersihkan pembatasan CMD, Regedit & RestrictRun di seluruh akun non-built-in lokal (termasuk Operator)
    $allNonBuiltIn = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object {
        $sidS = if ($null -ne $_.SID) { $_.SID.Value } else { "" }
        -not ($sidS -match "-(500|501|503|504)$" -or $_.Name -in @("Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount"))
    })

    foreach ($opObj in $allNonBuiltIn) {
        $uName = $opObj.Name
        if ($DryRun) {
            Write-RollbackLog "[SIMULASI] Hapus DisableCMD, DisableRegistryTools, dan RestrictRun dari hive profil '$uName'." "SIMULASI" $Callback
        } else {
            $opSid        = $opObj.SID.Value
            $loadedPath   = "Registry::HKEY_USERS\$opSid"
            $tempMountKey = "HKU\WCH_RbTempOp"
            $mountedTemp  = $false
            $hiveRoot     = ""
            try {
                if (Test-Path $loadedPath) {
                    $hiveRoot = $loadedPath
                } else {
                    $profKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$opSid"
                    if (Test-Path $profKey) {
                        $pDir = (Get-ItemProperty -Path $profKey -Name "ProfileImagePath" -ErrorAction SilentlyContinue).ProfileImagePath
                        $ntu  = if ($null -ne $pDir -and $pDir -ne "") { Join-Path $pDir "NTUSER.DAT" } else { "" }
                        if ($ntu -ne "" -and (Test-Path $ntu)) {
                            $lp = Start-Process -FilePath "reg.exe" -ArgumentList @("load", $tempMountKey, "`"$ntu`"") -Wait -PassThru -WindowStyle Hidden
                            if ($lp.ExitCode -eq 0) {
                                $mountedTemp = $true
                                $hiveRoot = "Registry::HKEY_USERS\WCH_RbTempOp"
                            }
                        }
                    }
                }
                if ($hiveRoot -ne "") {
                    $cmdPol = Join-Path $hiveRoot "Software\Policies\Microsoft\Windows\System"
                    $regPol = Join-Path $hiveRoot "Software\Microsoft\Windows\CurrentVersion\Policies\System"
                    $expPol = Join-Path $hiveRoot "Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
                    $resSub = Join-Path $expPol "RestrictRun"
                    if (Test-Path $cmdPol) { Remove-ItemProperty -Path $cmdPol -Name "DisableCMD" -ErrorAction SilentlyContinue }
                    if (Test-Path $regPol) { Remove-ItemProperty -Path $regPol -Name "DisableRegistryTools" -ErrorAction SilentlyContinue }
                    if (Test-Path $expPol) { Remove-ItemProperty -Path $expPol -Name "RestrictRun" -ErrorAction SilentlyContinue }
                    if (Test-Path $resSub) { Remove-Item -Path $resSub -Recurse -Force -ErrorAction SilentlyContinue }
                    Write-RollbackLog "Pembatasan CMD, Regedit, dan RestrictRun pada profil '$uName' dibersihkan." "OK" $Callback
                }
            } catch {
                Write-RollbackLog "Peringatan saat rollback hive profil '$uName': $($_.Exception.Message)" "WARN" $Callback
            } finally {
                if ($mountedTemp) {
                    [GC]::Collect()
                    [GC]::WaitForPendingFinalizers()
                    Start-Sleep -Milliseconds 300
                    Start-Process -FilePath "reg.exe" -ArgumentList @("unload", $tempMountKey) -Wait -WindowStyle Hidden | Out-Null
                }
            }
        }
    }

    if ($RemoveOperatorAccount) {
        if ($env:USERNAME -ieq $opName) {
            Write-RollbackLog "Tidak dapat menghapus akun '$opName' karena sedang digunakan untuk login saat ini." "WARN" $Callback
        } else {
            $u = Get-LocalUser -Name $opName -ErrorAction SilentlyContinue
            if ($null -ne $u) {
                if ($DryRun) {
                    Write-RollbackLog "[SIMULASI] Akan menghapus akun lokal '$opName'" "SIMULASI" $Callback
                } else {
                    Remove-LocalUser -Name $opName -ErrorAction SilentlyContinue
                    Write-RollbackLog "Akun lokal '$opName' telah dihapus sesuai permintaan (-RemoveOperatorAccount)." "OK" $Callback
                }
            }
        }
    } else {
        Write-RollbackLog "Akun lokal '$opName' TIDAK dihapus otomatis demi keamanan file profil user. Hapus manual jika perlu." "INFO" $Callback
    }

    # 11. Refresh Group Policy pada Windows Pro+
    $cvKey = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue
    $editionId = ""
    if ($null -ne $cvKey -and $null -ne $cvKey.EditionID) { $editionId = $cvKey.EditionID }
    if ($editionId -notmatch "^Core" -and -not $DryRun) {
        try {
            Start-Process -FilePath "gpupdate.exe" -ArgumentList "/target:computer /force" -Wait -PassThru -WindowStyle Hidden | Out-Null
            Write-RollbackLog "Sinkronisasi Group Policy (gpupdate) selesai." "OK" $Callback
        } catch {
            Write-RollbackLog "Peringatan gpupdate: $($_.Exception.Message)" "WARN" $Callback
        }
    }

    Write-RollbackLog "ROLLBACK SELESAI! Seluruh pengaturan telah dikembalikan ke default. Log: $logFile" "OK" $Callback
    Write-RollbackLog "Disarankan melakukan Restart komputer agar seluruh layanan (seperti USBSTOR dan Explorer) pulih penuh." "INFO" $Callback
    return $true
}

# ==============================================================================
# EKSEKUSI LANGSUNG JIKA DIJALANKAN SEBAGAI SKRIP MANDIRI (BUKAN DOT-SOURCED)
# ==============================================================================
if ($MyInvocation.InvocationName -ne '.') {
    $runConfigPath = $script:RollbackCliConfigPath
    if ($runConfigPath -eq "") {
        $runConfigPath = Join-Path $script:ToolkitRoot "config.json"
    }

    $useSnapshot = $false
    if ($script:RollbackCliMode -eq "Snapshot") {
        $useSnapshot = $true
    } elseif ($script:RollbackCliMode -eq "Auto") {
        if ($script:RollbackCliSnapshotPath -ne "" -or (Get-AvailableBackupSnapshots).Count -gt 0) {
            $useSnapshot = $true
        }
    }

    if ($useSnapshot) {
        $ok = Invoke-SnapshotRollback -TargetSnapshotPath $script:RollbackCliSnapshotPath `
            -DryRun:$script:RollbackCliDryRun `
            -Callback $script:RollbackCliLogCallback
    } else {
        $ok = Invoke-HardeningRollback -ConfigFilePath $runConfigPath `
            -DryRun:$script:RollbackCliDryRun `
            -RemoveOperatorAccount:$script:RollbackCliRemoveOperatorAccount `
            -Callback $script:RollbackCliLogCallback
    }

    if (-not $ok) {
        exit 1
    }
}
