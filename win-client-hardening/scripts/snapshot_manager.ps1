<#
.SYNOPSIS
    Modul Disiplin Backup & Exact Restore Snapshot (Registry, Firewall, SSH & State) v2.0.
.DESCRIPTION
    Menyimpan seluruh backup sistem ke folder terpisah: backups\backup_YYYYMMDD_HHmmss\
      - registry\*_YYYYMMDD_HHmmss.reg     : Export penuh semua cabang Registry yang disentuh
      - firewall_YYYYMMDD_HHmmss.wfw       : Export penuh konfigurasi Windows Firewall (netsh advfirewall)
      - sshd_config_YYYYMMDD_HHmmss.bak    : Cadangan konfigurasi OpenSSH bila ada
      - state_before_YYYYMMDD_HHmmss.json  : Metadata state awal (key Registry yang dulu belum ada,
                                             Defender CFA/PUA/ASR, ExecutionPolicy, audit daftar User)

    PRINSIP SAFETY (FAIL-SAFE):
      - Setiap proses Apply WAJIB memanggil New-SystemBackupSnapshot lebih dulu.
      - Jika backup gagal dibuat, proses Apply harus dibatalkan sebelum menyentuh Registry.
      - Saat Restore Snapshot, key baru yang dulunya tidak ada dihapus bersih, key lama di-import ulang,
        Firewall .wfw di-import ulang, dan Defender/ExecutionPolicy dikembalikan persis seperti semula.
      - Akun User lokal TIDAK pernah dihapus otomatis saat restore demi keamanan data profil.
#>

$script:SnapToolkitRoot = Split-Path -Parent $PSScriptRoot
$script:BackupsRootDir  = Join-Path $script:SnapToolkitRoot "backups"

if (-not (Test-Path $script:BackupsRootDir)) {
    New-Item -Path $script:BackupsRootDir -ItemType Directory -Force | Out-Null
}

$script:TrackedRegistryKeys = @(
    @{ Id = "uac_system";        PsPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";   RegPath = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";   CleanBeforeImport = $false },
    @{ Id = "wsh_settings";      PsPath = "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings";             RegPath = "HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings";             CleanBeforeImport = $false },
    @{ Id = "usbstor";           PsPath = "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR";                   RegPath = "HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR";                   CleanBeforeImport = $false },
    @{ Id = "storage_policies";  PsPath = "HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies";      RegPath = "HKLM\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies";      CleanBeforeImport = $true  },
    @{ Id = "removable_storage"; PsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"; RegPath = "HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"; CleanBeforeImport = $true  },
    @{ Id = "chrome_policy";     PsPath = "HKLM:\SOFTWARE\Policies\Google\Chrome";                             RegPath = "HKLM\SOFTWARE\Policies\Google\Chrome";                             CleanBeforeImport = $true  },
    @{ Id = "edge_policy";       PsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Edge";                            RegPath = "HKLM\SOFTWARE\Policies\Microsoft\Edge";                            CleanBeforeImport = $true  },
    @{ Id = "srp_safer";         PsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers";   RegPath = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers";   CleanBeforeImport = $true  },
    @{ Id = "explorer_policy";   PsPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; RegPath = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; CleanBeforeImport = $false },
    @{ Id = "installer_hklm";    PsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer";               RegPath = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer";               CleanBeforeImport = $true  },
    @{ Id = "installer_hkcu";    PsPath = "HKCU:\Software\Policies\Microsoft\Windows\Installer";               RegPath = "HKCU\Software\Policies\Microsoft\Windows\Installer";               CleanBeforeImport = $true  },
    @{ Id = "dnsclient_llmnr";   PsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";            RegPath = "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";            CleanBeforeImport = $false },
    @{ Id = "lanmanserver_smb";  PsPath = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";   RegPath = "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";   CleanBeforeImport = $false },
    @{ Id = "office_hklm";       PsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Office\16.0";                     RegPath = "HKLM\SOFTWARE\Policies\Microsoft\Office\16.0";                     CleanBeforeImport = $true  },
    @{ Id = "office_hkcu";       PsPath = "HKCU:\Software\Policies\Microsoft\Office\16.0";                     RegPath = "HKCU\Software\Policies\Microsoft\Office\16.0";                     CleanBeforeImport = $true  },
    @{ Id = "explorer_advanced"; PsPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"; RegPath = "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"; CleanBeforeImport = $false },
    @{ Id = "windows_feeds";     PsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds";           RegPath = "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds";           CleanBeforeImport = $true  },
    @{ Id = "widgets_dsh";       PsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Dsh";                             RegPath = "HKLM\SOFTWARE\Policies\Microsoft\Dsh";                             CleanBeforeImport = $true  },
    @{ Id = "cloud_content";     PsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent";            RegPath = "HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent";            CleanBeforeImport = $true  },
    @{ Id = "gamedvr_policy";    PsPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR";                 RegPath = "HKLM\SOFTWARE\Policies\Microsoft\Windows\GameDVR";                 CleanBeforeImport = $true  },
    @{ Id = "tcpip_print_ports"; PsPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports"; RegPath = "HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports"; CleanBeforeImport = $false }
)

function Write-SnapLog {
    param(
        [string]$Message,
        [string]$Level = "INFO",
        [scriptblock]$Callback = $null
    )
    if ($null -ne $Callback) {
        & $Callback "[BACKUP] $Message" $Level
    } else {
        $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        $color = "Gray"
        switch ($Level) {
            "OK"       { $color = "Green" }
            "WARN"     { $color = "Yellow" }
            "ERROR"    { $color = "Red" }
            "SIMULASI" { $color = "Cyan" }
        }
        Write-Host "[$ts] [$Level] [BACKUP] $Message" -ForegroundColor $color
    }
}

# ==============================================================================
# FUNGSI BUAT SNAPSHOT BACKUP LENGKAP (REGISTRY + FIREWALL + SSH + STATE JSON)
# ==============================================================================
function New-SystemBackupSnapshot {
    param(
        [string]$Reason = "Otomatis sebelum perubahan hardening",
        [switch]$IncludeRestorePoint,
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    $stamp      = Get-Date -Format "yyyyMMdd_HHmmss"
    $backupId   = "backup_" + $stamp
    $backupPath = Join-Path $script:BackupsRootDir $backupId
    $regDir     = Join-Path $backupPath "registry"

    if ($DryRun) {
        Write-SnapLog "[SIMULASI] Akan membuat snapshot backup lengkap di: $backupPath" "SIMULASI" $Callback
        return New-Object PSObject -Property @{
            Success    = $true
            BackupId   = $backupId
            BackupPath = $backupPath
            Simulated  = $true
        }
    }

    try {
        if (-not (Test-Path $script:BackupsRootDir)) {
            New-Item -Path $script:BackupsRootDir -ItemType Directory -Force | Out-Null
        }
        New-Item -Path $backupPath -ItemType Directory -Force | Out-Null
        New-Item -Path $regDir     -ItemType Directory -Force | Out-Null

        # 1. Export semua cabang Registry yang ada & catat key yang belum ada
        $regManifest = @()
        $exportedRegCount = 0

        foreach ($item in $script:TrackedRegistryKeys) {
            $exists     = Test-Path $item.PsPath
            $fileName   = "{0}_{1}.reg" -f $item.Id, $stamp
            $outFile    = Join-Path $regDir $fileName
            $exportedOk = $false

            if ($exists) {
                $proc = Start-Process -FilePath "reg.exe" -ArgumentList @("export", "`"$($item.RegPath)`"", "`"$outFile`"", "/y") -Wait -PassThru -WindowStyle Hidden
                if ($proc.ExitCode -eq 0 -and (Test-Path $outFile)) {
                    $exportedOk = $true
                    $exportedRegCount++
                }
            }

            $regManifest += New-Object PSObject -Property @{
                Id                = $item.Id
                PsPath            = $item.PsPath
                RegPath           = $item.RegPath
                CleanBeforeImport = [bool]$item.CleanBeforeImport
                ExistedBefore     = [bool]$exists
                ExportedFile      = if ($exportedOk) { $fileName } else { "" }
            }
        }

        # 2. Export penuh konfigurasi Windows Firewall (.wfw) & backup sshd_config bila ada
        $fwFileName = "firewall_{0}.wfw" -f $stamp
        $fwFilePath = Join-Path $backupPath $fwFileName
        $fwExported = $false
        try {
            $fwProc = Start-Process -FilePath "netsh.exe" -ArgumentList @("advfirewall", "export", "`"$fwFilePath`"") -Wait -PassThru -WindowStyle Hidden
            if ($fwProc.ExitCode -eq 0 -and (Test-Path $fwFilePath)) {
                $fwExported = $true
            }
        } catch {
            Write-SnapLog "Peringatan: Export Firewall .wfw dilewati: $($_.Exception.Message)" "WARN" $Callback
        }

        $sshBackupName = ""
        $sshdCfgPath = Join-Path $env:ProgramData "ssh\sshd_config"
        if (Test-Path $sshdCfgPath) {
            try {
                $sshBackupName = "sshd_config_{0}.bak" -f $stamp
                Copy-Item -Path $sshdCfgPath -Destination (Join-Path $backupPath $sshBackupName) -Force -ErrorAction Stop
            } catch {
                $sshBackupName = ""
            }
        }

        # 3. Tangkap state Defender, ExecutionPolicy, dan Audit User saat ini
        $defPua     = $false
        $defCfaMode = "Disabled"
        $defCfaApps = @()
        $defAsrIds  = @()
        $defAsrActs = @()
        $defAvail   = $false

        $svc = Get-Service -Name "WinDefend" -ErrorAction SilentlyContinue
        if ($null -ne $svc -and $svc.Status -eq "Running" -and (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
            try {
                $mp = Get-MpPreference -ErrorAction Stop
                $defAvail   = $true
                $defPua     = ([int]$mp.PUAProtection -eq 1)
                switch ([int]$mp.EnableControlledFolderAccess) {
                    1 { $defCfaMode = "Enabled" }
                    2 { $defCfaMode = "AuditMode" }
                    default { $defCfaMode = "Disabled" }
                }
                if ($null -ne $mp.ControlledFolderAccessAllowedApplications) {
                    $defCfaApps = @($mp.ControlledFolderAccessAllowedApplications | Where-Object { $_ -ne $null -and $_ -ne "" })
                }
                if ($null -ne $mp.AttackSurfaceReductionRules_Ids) {
                    $defAsrIds = @($mp.AttackSurfaceReductionRules_Ids)
                }
                if ($null -ne $mp.AttackSurfaceReductionRules_Actions) {
                    $defAsrActs = @($mp.AttackSurfaceReductionRules_Actions | ForEach-Object { $_.ToString() })
                }
            } catch {}
        }

        $execPol = "Undefined"
        try { $execPol = (Get-ExecutionPolicy -Scope LocalMachine -ErrorAction Stop).ToString() } catch {}

        $userAudit = @()
        try {
            $userAudit = @(Get-LocalUser -ErrorAction Stop | ForEach-Object {
                New-Object PSObject -Property @{
                    Name     = $_.Name
                    FullName = $_.FullName
                    Enabled  = [bool]$_.Enabled
                }
            })
        } catch {}

        # 4. Tulis manifest state_before_YYYYMMDD_HHmmss.json
        $stateFileName = "state_before_{0}.json" -f $stamp
        $stateFilePath = Join-Path $backupPath $stateFileName

        $manifest = New-Object PSObject -Property @{
            BackupId         = $backupId
            Timestamp        = $stamp
            CreatedAt        = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
            Reason           = $Reason
            ComputerName     = $env:COMPUTERNAME
            CreatedBy        = $env:USERNAME
            FirewallBackup   = if ($fwExported) { $fwFileName } else { "" }
            SshConfigBackup  = $sshBackupName
            RegistryKeys     = $regManifest
            ExecutionPolicy  = $execPol
            Defender         = New-Object PSObject -Property @{
                Available      = $defAvail
                PuaEnabled     = $defPua
                CfaMode        = $defCfaMode
                CfaAllowedApps = $defCfaApps
                AsrIds         = $defAsrIds
                AsrActions     = $defAsrActs
            }
            UsersAudit       = $userAudit
        }

        $jsonText = $manifest | ConvertTo-Json -Depth 10
        [System.IO.File]::WriteAllText($stateFilePath, $jsonText + "`r`n", (New-Object System.Text.UTF8Encoding($false)))

        Write-SnapLog "Snapshot backup BERHASIL dibuat: $backupId (Registry=$exportedRegCount file .reg, Firewall=$fwExported)." "OK" $Callback

        if ($IncludeRestorePoint) {
            try {
                Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
                Checkpoint-Computer -Description ("WinClientHardening_" + $stamp) -RestorePointType "MODIFY_SETTINGS" -ErrorAction Stop
                Write-SnapLog "Windows System Restore Point berhasil dibuat." "OK" $Callback
            } catch {
                Write-SnapLog "System Restore Point dilewati (wajar di VirtualBox / batas 24 jam): $($_.Exception.Message)" "WARN" $Callback
            }
        }

        return New-Object PSObject -Property @{
            Success          = $true
            BackupId         = $backupId
            BackupPath       = $backupPath
            StateFile        = $stateFilePath
            RegCount         = $exportedRegCount
            FirewallBackedUp = $fwExported
            Simulated        = $false
        }
    } catch {
        Write-SnapLog "GAGAL KRITIS membuat snapshot backup: $($_.Exception.Message)" "ERROR" $Callback
        return New-Object PSObject -Property @{
            Success    = $false
            BackupId   = $backupId
            BackupPath = $backupPath
            Error      = $_.Exception.Message
        }
    }
}

# ==============================================================================
# FUNGSI DAFTAR SNAPSHOT BACKUP YANG TERSEDIA (TERBARU DI ATAS)
# ==============================================================================
function Get-AvailableBackupSnapshots {
    $list = @()
    if (-not (Test-Path $script:BackupsRootDir)) { return $list }

    $dirs = Get-ChildItem -Path $script:BackupsRootDir -Directory -Filter "backup_*" -ErrorAction SilentlyContinue | Sort-Object Name -Descending
    foreach ($d in $dirs) {
        $stateFiles = @(Get-ChildItem -Path $d.FullName -File -Filter "state_before_*.json" -ErrorAction SilentlyContinue)
        if ($stateFiles.Count -eq 0) { continue }

        try {
            $meta = (Get-Content -Path $stateFiles[0].FullName -Raw -Encoding UTF8) | ConvertFrom-Json
            $regCnt = @($meta.RegistryKeys | Where-Object { $_.ExportedFile -ne "" }).Count
            $hasFw  = ($null -ne $meta.FirewallBackup -and $meta.FirewallBackup -ne "")
            $label  = "{0}  |  {1}  (Reg:{2}, FW:{3})" -f $meta.CreatedAt, $meta.Reason, $regCnt, $(if ($hasFw) { "Ya" } else { "Tidak" })

            $list += New-Object PSObject -Property @{
                BackupId      = $meta.BackupId
                BackupPath    = $d.FullName
                StateFile     = $stateFiles[0].FullName
                CreatedAt     = $meta.CreatedAt
                Reason        = $meta.Reason
                ComputerName  = $meta.ComputerName
                CreatedBy     = $meta.CreatedBy
                RegCount      = $regCnt
                HasFirewall   = $hasFw
                DisplayLabel  = $label
            }
        } catch {}
    }
    return $list
}

# ==============================================================================
# FUNGSI EXACT RESTORE DARI SNAPSHOT TERTENTU
# ==============================================================================
function Restore-SystemBackupSnapshot {
    param(
        [Parameter(Mandatory = $true)]
        [string]$BackupPath,

        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    if (-not (Test-Path $BackupPath)) {
        Write-SnapLog "Folder snapshot backup tidak ditemukan: $BackupPath" "ERROR" $Callback
        return $false
    }

    $stateFiles = @(Get-ChildItem -Path $BackupPath -File -Filter "state_before_*.json" -ErrorAction SilentlyContinue)
    if ($stateFiles.Count -eq 0) {
        Write-SnapLog "File manifest state_before_*.json tidak ditemukan di $BackupPath" "ERROR" $Callback
        return $false
    }

    try {
        $meta = (Get-Content -Path $stateFiles[0].FullName -Raw -Encoding UTF8) | ConvertFrom-Json
    } catch {
        Write-SnapLog "Gagal membaca manifest snapshot: $($_.Exception.Message)" "ERROR" $Callback
        return $false
    }

    Write-SnapLog "Memulihkan Exact Snapshot: $($meta.BackupId) (Dibuat: $($meta.CreatedAt) - $($meta.Reason))" "INFO" $Callback

    # 1. Pulihkan seluruh cabang Registry persis seperti sebelum perubahan
    $regDir = Join-Path $BackupPath "registry"
    $restoredReg = 0
    $removedNew  = 0

    foreach ($rk in $meta.RegistryKeys) {
        if ($rk.ExistedBefore -eq $false) {
            if (Test-Path $rk.PsPath) {
                if ($DryRun) {
                    Write-SnapLog "[SIMULASI] Hapus key Registry baru (dulunya tidak ada): $($rk.PsPath)" "SIMULASI" $Callback
                } else {
                    Remove-Item -Path $rk.PsPath -Recurse -Force -ErrorAction SilentlyContinue
                    $removedNew++
                }
            }
        } elseif ($null -ne $rk.ExportedFile -and $rk.ExportedFile -ne "") {
            $regFile = Join-Path $regDir $rk.ExportedFile
            if (Test-Path $regFile) {
                if ($DryRun) {
                    Write-SnapLog "[SIMULASI] Import ulang Registry: $($rk.ExportedFile) -> $($rk.RegPath)" "SIMULASI" $Callback
                } else {
                    if ($rk.CleanBeforeImport -eq $true -and (Test-Path $rk.PsPath)) {
                        Remove-Item -Path $rk.PsPath -Recurse -Force -ErrorAction SilentlyContinue
                    }
                    $p = Start-Process -FilePath "reg.exe" -ArgumentList @("import", "`"$regFile`"") -Wait -PassThru -WindowStyle Hidden
                    if ($p.ExitCode -eq 0) {
                        $restoredReg++
                    } else {
                        Write-SnapLog "Peringatan: reg import gagal (kode $($p.ExitCode)) untuk $($rk.ExportedFile)" "WARN" $Callback
                    }
                }
            }
        }
    }
    if (-not $DryRun) {
        Write-SnapLog "Registry dipulihkan: $restoredReg file .reg di-import ulang, $removedNew key baru dihapus bersih." "OK" $Callback
    }

    # 2. Pulihkan Windows Firewall dari file .wfw & sshd_config.bak bila ada
    if ($null -ne $meta.FirewallBackup -and $meta.FirewallBackup -ne "") {
        $fwFile = Join-Path $BackupPath $meta.FirewallBackup
        if (Test-Path $fwFile) {
            if ($DryRun) {
                Write-SnapLog "[SIMULASI] Import ulang konfigurasi Windows Firewall dari $($meta.FirewallBackup)" "SIMULASI" $Callback
            } else {
                $pFw = Start-Process -FilePath "netsh.exe" -ArgumentList @("advfirewall", "import", "`"$fwFile`"") -Wait -PassThru -WindowStyle Hidden
                if ($pFw.ExitCode -eq 0) {
                    Write-SnapLog "Windows Firewall berhasil dipulihkan persis ke kondisi snapshot ($($meta.FirewallBackup))." "OK" $Callback
                } else {
                    Write-SnapLog "Peringatan: netsh advfirewall import keluar dengan kode $($pFw.ExitCode)." "WARN" $Callback
                }
            }
        }
    }

    if ($null -ne $meta.SshConfigBackup -and $meta.SshConfigBackup -ne "") {
        $sshBak = Join-Path $BackupPath $meta.SshConfigBackup
        $sshdDst = Join-Path $env:ProgramData "ssh\sshd_config"
        if ((Test-Path $sshBak) -and (Test-Path (Split-Path -Parent $sshdDst))) {
            if ($DryRun) {
                Write-SnapLog "[SIMULASI] Pulihkan sshd_config dari $($meta.SshConfigBackup)" "SIMULASI" $Callback
            } else {
                Copy-Item -Path $sshBak -Destination $sshdDst -Force -ErrorAction SilentlyContinue
                $sshdSvc = Get-Service -Name "sshd" -ErrorAction SilentlyContinue
                if ($null -ne $sshdSvc -and $sshdSvc.Status -eq "Running") {
                    Restart-Service -Name "sshd" -ErrorAction SilentlyContinue
                }
                Write-SnapLog "Konfigurasi OpenSSH (sshd_config) dipulihkan dari $($meta.SshConfigBackup)." "OK" $Callback
            }
        }
    }

    # 3. Pulihkan Windows Defender (PUA, CFA Mode, Daftar Aplikasi CFA, ASR)
    if ($null -ne $meta.Defender -and $meta.Defender.Available -eq $true) {
        $svc = Get-Service -Name "WinDefend" -ErrorAction SilentlyContinue
        if ($null -ne $svc -and $svc.Status -eq "Running" -and (Get-Command Set-MpPreference -ErrorAction SilentlyContinue)) {
            if ($DryRun) {
                Write-SnapLog "[SIMULASI] Pulihkan Defender CFA=$($meta.Defender.CfaMode), PUA=$($meta.Defender.PuaEnabled), AllowedApps=$(@($meta.Defender.CfaAllowedApps).Count)" "SIMULASI" $Callback
            } else {
                try {
                    $puaVal = if ($meta.Defender.PuaEnabled -eq $true) { "Enabled" } else { "Disabled" }
                    Set-MpPreference -PUAProtection $puaVal -ErrorAction SilentlyContinue
                    Set-MpPreference -EnableControlledFolderAccess $meta.Defender.CfaMode -ErrorAction SilentlyContinue

                    $curMp = Get-MpPreference -ErrorAction SilentlyContinue
                    $curApps = @()
                    if ($null -ne $curMp -and $null -ne $curMp.ControlledFolderAccessAllowedApplications) {
                        $curApps = @($curMp.ControlledFolderAccessAllowedApplications)
                    }
                    $oldApps = @()
                    if ($null -ne $meta.Defender.CfaAllowedApps) {
                        $oldApps = @($meta.Defender.CfaAllowedApps)
                    }

                    foreach ($ca in $curApps) {
                        if ($oldApps -notcontains $ca) {
                            Remove-MpPreference -ControlledFolderAccessAllowedApplications $ca -ErrorAction SilentlyContinue
                        }
                    }
                    foreach ($oa in $oldApps) {
                        if ($curApps -notcontains $oa) {
                            Add-MpPreference -ControlledFolderAccessAllowedApplications $oa -ErrorAction SilentlyContinue
                        }
                    }

                    if ($null -ne $curMp -and $null -ne $curMp.AttackSurfaceReductionRules_Ids) {
                        $oldAsrIds = @()
                        if ($null -ne $meta.Defender.AsrIds) { $oldAsrIds = @($meta.Defender.AsrIds) }
                        $toRemoveAsr = @($curMp.AttackSurfaceReductionRules_Ids | Where-Object { $oldAsrIds -notcontains $_ })
                        if ($toRemoveAsr.Count -gt 0) {
                            Remove-MpPreference -AttackSurfaceReductionRules_Ids $toRemoveAsr -ErrorAction SilentlyContinue
                        }
                    }
                    Write-SnapLog "Windows Defender (PUA, CFA, Whitelist Apps) dipulihkan ke kondisi snapshot." "OK" $Callback
                } catch {
                    Write-SnapLog "Peringatan saat memulihkan Defender: $($_.Exception.Message)" "WARN" $Callback
                }
            }
        }
    }

    # 4. Pulihkan PowerShell ExecutionPolicy
    if ($null -ne $meta.ExecutionPolicy -and $meta.ExecutionPolicy -ne "") {
        if ($DryRun) {
            Write-SnapLog "[SIMULASI] Pulihkan PowerShell ExecutionPolicy LocalMachine -> $($meta.ExecutionPolicy)" "SIMULASI" $Callback
        } else {
            try {
                Set-ExecutionPolicy -ExecutionPolicy $meta.ExecutionPolicy -Scope LocalMachine -Force -ErrorAction Stop
                Write-SnapLog "PowerShell ExecutionPolicy dipulihkan ke: $($meta.ExecutionPolicy)." "OK" $Callback
            } catch {
                # Saat dijalankan lewat .bat (-ExecutionPolicy Bypass), PowerShell tetap menulis scope LocalMachine
                # namun melempar PSSecurityException karena scope Process sedang aktif. Verifikasi nilai aktualnya:
                $curLm = (Get-ExecutionPolicy -Scope LocalMachine -ErrorAction SilentlyContinue).ToString()
                if ($curLm -ieq $meta.ExecutionPolicy) {
                    Write-SnapLog "PowerShell ExecutionPolicy LocalMachine dipulihkan ke: $($meta.ExecutionPolicy) (terverifikasi)." "OK" $Callback
                } else {
                    Write-SnapLog "ExecutionPolicy tidak diubah: $($_.Exception.Message)" "WARN" $Callback
                }
            }
        }
    }

    # 5. Refresh Group Policy pada Windows Pro+
    $cv = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue
    $ed = if ($null -ne $cv -and $null -ne $cv.EditionID) { $cv.EditionID } else { "" }
    if ($ed -notmatch "^Core" -and -not $DryRun) {
        try {
            Start-Process -FilePath "gpupdate.exe" -ArgumentList "/target:computer /force" -Wait -PassThru -WindowStyle Hidden | Out-Null
            Write-SnapLog "Sinkronisasi Group Policy (gpupdate) selesai." "OK" $Callback
        } catch {}
    }

    Write-SnapLog "EXACT RESTORE SELESAI! Akun User lokal tidak dihapus otomatis demi keamanan data." "OK" $Callback
    return $true
}
