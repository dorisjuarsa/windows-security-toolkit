<#
.SYNOPSIS
    Engine Utama Security Hardening Client Windows 10/11 (Pro & Home).
.DESCRIPTION
    Menerapkan konfigurasi keamanan dasar (baseline security hardening) secara modular
    berdasarkan file config.json.

    Fitur Utama:
      - Edition-aware: Otomatis mendeteksi Windows 10/11 Pro vs Home dan menolak Windows Server.
      - VirtualBox-safe: Tidak memutus Guest Additions, jaringan lokal, akun Admin, atau AnyDesk.
      - Backup otomatis: Membuat cadangan Registry (logs\backup_*) dan Restore Point (best-effort).
      - Modular: Akun Operator, UAC, Anti-Ransomware/WSH, Office 2021 Macro, Defender CFA + Whitelist,
        Windows Firewall, Kontrol USB Storage, dan Kebijakan Google Chrome.
      - Mendukung mode simulasi (-DryRun) tanpa mengubah sistem.
.EXAMPLE
    .\apply_hardening.ps1
    .\apply_hardening.ps1 -DryRun
    .\apply_hardening.ps1 -ConfigPath "..\config.json"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$ConfigPath = "",

    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [switch]$ForceServer,

    [Parameter(Mandatory = $false)]
    [string[]]$SkipModules = @(),

    [Parameter(Mandatory = $false)]
    [string]$OverrideUsbMode = "",

    [Parameter(Mandatory = $false)]
    [string]$OverrideChromeMode = "",

    [Parameter(Mandatory = $false)]
    [ValidateSet("Merge", "Replace")]
    [string]$ListApplyMode = "Merge",

    [Parameter(Mandatory = $false)]
    [securestring]$AdminPassword = $null,

    [Parameter(Mandatory = $false)]
    [securestring]$OperatorPassword = $null,

    [Parameter(Mandatory = $false)]
    [scriptblock]$LogCallback = $null
)

# ==============================================================================
# SIMPAN PARAMETER CLI SEBELUM DOT-SOURCE MODUL PENDAMPING
# (Mencegah param() default di modul anak menimpa $ConfigPath / $DryRun)
# ==============================================================================
$script:ApplyCliConfigPath         = $ConfigPath
$script:ApplyCliDryRun             = $DryRun.IsPresent
$script:ApplyCliForceServer        = $ForceServer.IsPresent
$script:ApplyCliSkipModules        = $SkipModules
$script:ApplyCliOverrideUsbMode    = $OverrideUsbMode
$script:ApplyCliOverrideChromeMode = $OverrideChromeMode
$script:ApplyCliListApplyMode      = $ListApplyMode
$script:ApplyCliAdminPassword      = $AdminPassword
$script:ApplyCliOperatorPassword   = $OperatorPassword
$script:ApplyCliLogCallback        = $LogCallback

# ==============================================================================
# INISIALISASI PATH & IMPORT MODUL PENDAMPING
# ==============================================================================
$script:ToolkitRoot   = Split-Path -Parent $PSScriptRoot
$script:LogsDir       = Join-Path $script:ToolkitRoot "logs"
$script:BackupsDir    = Join-Path $script:ToolkitRoot "backups"
$script:FirewallGroup = "WinClientHardening"
$script:CurrentLogFile = ""

if (-not (Test-Path $script:LogsDir)) {
    New-Item -Path $script:LogsDir -ItemType Directory -Force | Out-Null
}
if (-not (Test-Path $script:BackupsDir)) {
    New-Item -Path $script:BackupsDir -ItemType Directory -Force | Out-Null
}

# Muat modul USB, Chrome, OpenSSH & Snapshot Backup (dot-source agar fungsi bisa dipanggil langsung)
$usbScriptPath      = Join-Path $PSScriptRoot "usb_control.ps1"
$chromeScriptPath   = Join-Path $PSScriptRoot "chrome_policy.ps1"
$sshScriptPath      = Join-Path $PSScriptRoot "ssh_control.ps1"
$snapshotScriptPath = Join-Path $PSScriptRoot "snapshot_manager.ps1"

if (Test-Path $usbScriptPath)      { . $usbScriptPath }
if (Test-Path $chromeScriptPath)   { . $chromeScriptPath }
if (Test-Path $sshScriptPath)      { . $sshScriptPath }
if (Test-Path $snapshotScriptPath) { . $snapshotScriptPath }

# ==============================================================================
# FUNGSI LOGGING AUDIT TRAIL (KONSOL / GUI + FILE LOG)
# ==============================================================================
function Initialize-HardeningLogFile {
    param([string]$Prefix = "hardening")
    $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
    $script:CurrentLogFile = Join-Path $script:LogsDir ("{0}_{1}.log" -f $Prefix, $stamp)
    $header = "=== Windows Client Security Hardening Log ($stamp) ==="
    [System.IO.File]::WriteAllText($script:CurrentLogFile, $header + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
    return $script:CurrentLogFile
}

function Write-HardeningLog {
    param(
        [string]$Message,
        [ValidateSet("INFO", "OK", "WARN", "ERROR", "SIMULASI", "SECTION")]
        [string]$Level = "INFO",
        [scriptblock]$Callback = $null
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    if ($Level -eq "SECTION") {
        $line = "[$timestamp] ======================================================================"
        $line2 = "[$timestamp] [SECTION ] >>> $Message"
        if ($script:CurrentLogFile -ne "") {
            [System.IO.File]::AppendAllText($script:CurrentLogFile, $line + "`r`n" + $line2 + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
        }
        if ($null -ne $Callback) {
            & $Callback $line "INFO"
            & $Callback $line2 "SECTION"
        } else {
            Write-Host $line -ForegroundColor DarkCyan
            Write-Host $line2 -ForegroundColor Cyan
        }
        return
    }

    $lvlTag    = $Level.PadRight(8)
    $formatted = "[$timestamp] [$lvlTag] $Message"
    if ($script:CurrentLogFile -ne "") {
        [System.IO.File]::AppendAllText($script:CurrentLogFile, $formatted + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
    }

    if ($null -ne $Callback) {
        & $Callback $formatted $Level
    } else {
        $color = "White"
        switch ($Level) {
            "OK"       { $color = "Green" }
            "WARN"     { $color = "Yellow" }
            "ERROR"    { $color = "Red" }
            "SIMULASI" { $color = "Cyan" }
            default    { $color = "Gray" }
        }
        Write-Host $formatted -ForegroundColor $color
    }
}

# ==============================================================================
# FUNGSI GENERATE HARDWARE FINGERPRINT (KODE UNIK PC) & INFO SPESIFIKASI
# ==============================================================================
function Get-HardwareFingerprintInfo {
    <#
    .SYNOPSIS
        Menghasilkan Kode Unik PC stabil (format PC-XXXX-XXXX-XXXX) dari SHA-256
        BIOS UUID + CPU ID + Serial Motherboard (tidak berubah walau upgrade RAM/LAN),
        serta mengumpulkan info ringkas CPU, RAM, Disk C:, dan IP/MAC utama.
    #>
    param(
        [PSObject]$ComputerSystem = $null
    )

    $genericValues = @(
        "", "none", "n/a", "0", "default string", "to be filled by o.e.m.",
        "system serial number", "not specified", "not applicable",
        "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff"
    )

    # 1. SMBIOS / Motherboard UUID
    $uuid = ""
    try {
        $csp = Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
        if ($null -ne $csp -and $null -ne $csp.UUID) {
            $u = $csp.UUID.ToString().Trim()
            if ($genericValues -notcontains $u.ToLowerInvariant()) {
                $uuid = $u.ToUpperInvariant()
            }
        }
    } catch {}

    # 2. CPU Info & ProcessorId
    $cpuId   = ""
    $cpuName = "CPU Tidak Terbaca"
    try {
        $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $cpu) {
            if ($null -ne $cpu.ProcessorId) {
                $pidClean = $cpu.ProcessorId.ToString().Trim()
                if ($genericValues -notcontains $pidClean.ToLowerInvariant()) {
                    $cpuId = $pidClean.ToUpperInvariant()
                }
            }
            if ($null -ne $cpu.Name) {
                $cleanName = $cpu.Name.ToString() -replace "\(R\)|\(TM\)|CPU|@\s*[\d\.]+GHz", ""
                $cleanName = $cleanName -replace "\s+with\s+.*$", ""
                $cleanName = ($cleanName -replace "\s+", " ").Trim()
                if ($cleanName.Length -gt 28) { $cleanName = $cleanName.Substring(0, 28).Trim() }
                $cores = if ($null -ne $cpu.NumberOfCores) { " ($($cpu.NumberOfCores)C)" } else { "" }
                $cpuName = "$cleanName$cores"
            }
        }
    } catch {}

    # 3. Motherboard Serial Number
    $boardSerial = ""
    try {
        $bb = Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $bb -and $null -ne $bb.SerialNumber) {
            $sn = $bb.SerialNumber.ToString().Trim()
            if ($genericValues -notcontains $sn.ToLowerInvariant()) {
                $boardSerial = $sn.ToUpperInvariant()
            }
        }
    } catch {}

    # 4. Fallback MachineGuid Windows jika BIOS UUID & Serial Board kosong
    $seedParts = @()
    if ($uuid -ne "")        { $seedParts += "UUID:$uuid" }
    if ($cpuId -ne "")       { $seedParts += "CPU:$cpuId" }
    if ($boardSerial -ne "") { $seedParts += "MB:$boardSerial" }

    if ($seedParts.Count -eq 0) {
        try {
            $mg = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name "MachineGuid" -ErrorAction SilentlyContinue
            if ($null -ne $mg -and $null -ne $mg.MachineGuid) {
                $seedParts += "MG:$($mg.MachineGuid.ToString().Trim().ToUpperInvariant())"
            }
        } catch {}
    }
    if ($seedParts.Count -eq 0) {
        $seedParts += "HOST:$($env:COMPUTERNAME.ToUpperInvariant())"
    }

    # Hitung SHA-256 -> ambil 12 karakter hex -> format PC-XXXX-XXXX-XXXX
    $rawSeed  = $seedParts -join "|"
    $deviceId = "PC-0000-0000-0000"
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($rawSeed)
        $hashBytes = $sha.ComputeHash($bytes)
        $sha.Dispose()
        $hex = ([System.BitConverter]::ToString($hashBytes) -replace "-", "").Substring(0, 12).ToUpperInvariant()
        $deviceId = "PC-{0}-{1}-{2}" -f $hex.Substring(0, 4), $hex.Substring(4, 4), $hex.Substring(8, 4)
    } catch {}

    # 5. Total RAM (GB) - info spesifikasi saja (tidak masuk hash ID)
    $ramText = "-"
    try {
        $csObj = $ComputerSystem
        if ($null -eq $csObj) {
            $csObj = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
        }
        if ($null -ne $csObj -and $null -ne $csObj.TotalPhysicalMemory) {
            $gb = [math]::Round(([double]$csObj.TotalPhysicalMemory / 1GB), 1)
            if ($gb -ge 1 -and ([math]::Abs($gb - [math]::Round($gb)) -lt 0.15)) {
                $ramText = "{0} GB" -f ([int][math]::Round($gb))
            } else {
                $ramText = "{0} GB" -f $gb
            }
        }
    } catch {}

    # 6. Kapasitas Disk C:
    $diskText = "-"
    try {
        $diskC = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction SilentlyContinue
        if ($null -ne $diskC -and $null -ne $diskC.Size -and $diskC.Size -gt 0) {
            $freeGb  = [int][math]::Round(([double]$diskC.FreeSpace / 1GB))
            $totalGb = [int][math]::Round(([double]$diskC.Size / 1GB))
            $diskText = "{0}/{1} GB bebas" -f $freeGb, $totalGb
        }
    } catch {}

    # 7. IP & MAC Adapter Jaringan Utama (prioritas adapter aktif dengan Default Gateway)
    $primaryIp  = "-"
    $primaryMac = "-"
    try {
        $nics = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=TRUE" -ErrorAction SilentlyContinue)
        $selectedNic = $nics | Where-Object { $null -ne $_.DefaultIPGateway -and $_.DefaultIPGateway.Count -gt 0 } | Select-Object -First 1
        if ($null -eq $selectedNic) {
            $selectedNic = $nics | Where-Object {
                $null -ne $_.IPAddress -and (@($_.IPAddress | Where-Object { $_ -match "^\d+\.\d+\.\d+\.\d+$" -and $_ -ne "127.0.0.1" -and $_ -notlike "169.254.*" }).Count -gt 0)
            } | Select-Object -First 1
        }
        if ($null -ne $selectedNic) {
            $ipv4 = @($selectedNic.IPAddress | Where-Object { $_ -match "^\d+\.\d+\.\d+\.\d+$" }) | Select-Object -First 1
            if ($null -ne $ipv4) { $primaryIp = $ipv4 }
            if ($null -ne $selectedNic.MACAddress -and $selectedNic.MACAddress -ne "") {
                $primaryMac = $selectedNic.MACAddress.ToString().ToUpperInvariant()
            }
        }
    } catch {}

    return New-Object PSObject -Property @{
        DeviceId     = $deviceId
        SmbiosUuid   = $uuid
        CpuSummary   = $cpuName
        RamText      = $ramText
        DiskCSummary = $diskText
        PrimaryIp    = $primaryIp
        PrimaryMac   = $primaryMac
    }
}

# ==============================================================================
# FUNGSI DETEKSI LINGKUNGAN SISTEM (EDITION-AWARE & VIRTUALBOX-AWARE)
# ==============================================================================
function Get-SystemEnvironmentInfo {
    <#
    .SYNOPSIS
        Mendeteksi versi Windows (10/11), edisi (Pro vs Home), Server vs Client,
        hak Administrator, serta apakah berjalan di dalam VirtualBox.
    #>
    $isAdmin = $false
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        $isAdmin = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        $isAdmin = $false
    }

    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue

    $cvKey = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue
    $editionId = "Unknown"
    $productName = "Windows"
    $buildNumber = 0

    if ($null -ne $cvKey) {
        if ($null -ne $cvKey.EditionID)      { $editionId = $cvKey.EditionID }
        if ($null -ne $cvKey.ProductName)    { $productName = $cvKey.ProductName }
        if ($null -ne $cvKey.CurrentBuild)   { $buildNumber = [int]$cvKey.CurrentBuild }
    }

    if ($buildNumber -eq 0 -and $null -ne $os) {
        $buildNumber = [int]$os.BuildNumber
    }

    # Windows 11 memiliki build >= 22000 meskipun ProductName di registry kadang masih tertulis Windows 10
    $osFamily = "Windows 10"
    if ($buildNumber -ge 22000) {
        $osFamily = "Windows 11"
    } elseif ($buildNumber -lt 10240 -and $buildNumber -gt 0) {
        $osFamily = "Windows Lama (Tidak Didukung)"
    }

    # ProductType: 1 = Workstation (Client), 2 = Domain Controller, 3 = Server
    $productType = 1
    if ($null -ne $os) {
        $productType = [int]$os.ProductType
    }
    $isServer = ($productType -ne 1)

    # Deteksi Windows Home (EditionID diawali 'Core', misal Core, CoreSingleLanguage, CoreCountrySpecific, CoreN)
    $isHome = ($editionId -match "^Core")
    $editionCategory = "Pro/Enterprise/Education"
    if ($isHome) {
        $editionCategory = "Home"
    }

    # Deteksi VirtualBox (untuk informasi teknis di log & GUI)
    $isVirtualBox = $false
    $mfgModel = ""
    if ($null -ne $cs)   { $mfgModel += " " + $cs.Manufacturer + " " + $cs.Model }
    if ($null -ne $bios) { $mfgModel += " " + $bios.Manufacturer + " " + $bios.SerialNumber + " " + $bios.SMBIOSBIOSVersion }
    if ($mfgModel -match "VirtualBox|VBOX|innotek") {
        $isVirtualBox = $true
    }

    $hwInfo = Get-HardwareFingerprintInfo -ComputerSystem $cs

    return New-Object PSObject -Property @{
        ComputerName    = $env:COMPUTERNAME
        CurrentUser     = $env:USERNAME
        DeviceId        = $hwInfo.DeviceId
        SmbiosUuid      = $hwInfo.SmbiosUuid
        CpuSummary      = $hwInfo.CpuSummary
        RamText         = $hwInfo.RamText
        DiskCSummary    = $hwInfo.DiskCSummary
        PrimaryIp       = $hwInfo.PrimaryIp
        PrimaryMac      = $hwInfo.PrimaryMac
        OsFamily        = $osFamily
        ProductName     = $productName
        BuildNumber     = $buildNumber
        EditionID       = $editionId
        EditionCategory = $editionCategory
        IsHomeEdition   = $isHome
        IsServer        = $isServer
        ProductType     = $productType
        IsVirtualBox    = $isVirtualBox
        IsAdmin         = $isAdmin
    }
}

# ==============================================================================
# FUNGSI BANTU DUAL JSON (CONFIG.JSON + OVERRIDE CONFIG.LOCAL.JSON)
# ==============================================================================
function Get-LocalConfigPath {
    param([string]$BaseConfigPath)
    $dir = Split-Path -Parent $BaseConfigPath
    return (Join-Path $dir "config.local.json")
}

function Merge-ConfigObjects {
    <#
    .SYNOPSIS
        Menggabungkan objek konfigurasi lokal (config.local.json) menimpa config.json secara rekursif.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [PSObject]$Base,

        [Parameter(Mandatory = $true)]
        [PSObject]$Override
    )

    foreach ($prop in $Override.PSObject.Properties) {
        $name  = $prop.Name
        $ovVal = $prop.Value
        $existingProp = $Base.PSObject.Properties[$name]

        if ($null -ne $existingProp `
            -and $null -ne $existingProp.Value `
            -and $null -ne $ovVal `
            -and ($existingProp.Value -is [System.Management.Automation.PSCustomObject]) `
            -and ($ovVal -is [System.Management.Automation.PSCustomObject])) {
            Merge-ConfigObjects -Base $existingProp.Value -Override $ovVal | Out-Null
        } else {
            $Base | Add-Member -MemberType NoteProperty -Name $name -Value $ovVal -Force
        }
    }
    return $Base
}

function Get-HardeningConfig {
    param([string]$Path)
    if (-not (Test-Path $Path)) {
        throw "File konfigurasi tidak ditemukan: $Path"
    }
    $raw = Get-Content -Path $Path -Raw -Encoding UTF8
    $baseCfg = $raw | ConvertFrom-Json

    $localPath = Get-LocalConfigPath -BaseConfigPath $Path
    if (Test-Path $localPath) {
        $localRaw = Get-Content -Path $localPath -Raw -Encoding UTF8
        if (-not [string]::IsNullOrWhiteSpace($localRaw)) {
            $localCfg = $localRaw | ConvertFrom-Json
            $baseCfg = Merge-ConfigObjects -Base $baseCfg -Override $localCfg
        }
    }
    return $baseCfg
}

function Save-LocalConfigOverride {
    <#
    .SYNOPSIS
        Menyimpan perubahan parsial (seperti URL Chrome, Custom Firewall, OpenSSH)
        ke config.local.json agar config.json default repo Git tetap bersih.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [string]$BaseConfigPath,

        [Parameter(Mandatory = $true)]
        [PSObject]$PartialOverride
    )

    $localPath = Get-LocalConfigPath -BaseConfigPath $BaseConfigPath
    $currentLocal = New-Object PSObject

    if (Test-Path $localPath) {
        $rawLocal = Get-Content -Path $localPath -Raw -Encoding UTF8
        if (-not [string]::IsNullOrWhiteSpace($rawLocal)) {
            $currentLocal = $rawLocal | ConvertFrom-Json
        }
    } else {
        $currentLocal | Add-Member -MemberType NoteProperty -Name "_keterangan" -Value "Override konfigurasi lokal kantor (otomatis diabaikan Git). Nilai di sini menimpa config.json default." -Force
    }

    $merged = Merge-ConfigObjects -Base $currentLocal -Override $PartialOverride
    $jsonOut = $merged | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($localPath, $jsonOut + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
    return $localPath
}

# ==============================================================================
# FUNGSI BACKUP DISIPLIN (FAIL-SAFE) KE FOLDER BACKUPS\BACKUP_YYYYMMDD_HHmmss
# ==============================================================================
function Invoke-PreHardeningBackup {
    param(
        [PSObject]$Config,
        [string]$Reason = "Otomatis sebelum Apply Hardening",
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    Write-HardeningLog "Tahap 1: Disiplin Backup Lengkap (Registry, Firewall .wfw, SSH & State)" "SECTION" $Callback

    $script:ActiveBackupCallback = $Callback
    $snapBridge = {
        param($msg, $lvl)
        Write-HardeningLog -Message $msg -Level $lvl -Callback $script:ActiveBackupCallback
    }

    $includeRp = ($Config.general.create_restore_point -eq $true)
    $snapResult = New-SystemBackupSnapshot -Reason $Reason -IncludeRestorePoint:$includeRp -DryRun:$DryRun -Callback $snapBridge

    if (-not $snapResult.Success) {
        if ($Config.general.require_backup_before_apply -ne $false) {
            Write-HardeningLog "FAIL-SAFE: Backup gagal dibuat! Proses hardening DIBATALKAN demi keamanan sistem." "ERROR" $Callback
            return $false
        }
    }
    return $true
}

# ==============================================================================
# FUNGSI BANTU TERJEMAHKAN SID GRUP LOKAL (AMAN UNTUK WINDOWS EN & ID)
# ==============================================================================
function Get-LocalGroupNameBySid {
    param([string]$SidString)
    try {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($SidString)
        $ntAccount = $sid.Translate([System.Security.Principal.NTAccount]).Value
        # Format biasanya BUILTIN\Administrators -> ambil bagian setelah '\'
        if ($ntAccount -match "\\") {
            return ($ntAccount.Split("\")[1])
        }
        return $ntAccount
    } catch {
        if ($SidString -eq "S-1-5-32-544") { return "Administrators" }
        if ($SidString -eq "S-1-5-32-545") { return "Users" }
        return ""
    }
}

# ==============================================================================
# FUNGSI BANTU INPUT PASSWORD INTERAKTIF AMAN (CLI - TIDAK TERCATAT DI LOG/GIT)
# ==============================================================================
function Test-SecureStringsEqual {
    param(
        [securestring]$First,
        [securestring]$Second
    )
    if ($null -eq $First -or $null -eq $Second) { return $false }
    $bstr1 = [System.IntPtr]::Zero
    $bstr2 = [System.IntPtr]::Zero
    try {
        $bstr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($First)
        $bstr2 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Second)
        $str1  = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr1)
        $str2  = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr2)
        return ($str1 -ceq $str2)
    } finally {
        if ($bstr1 -ne [System.IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr1) }
        if ($bstr2 -ne [System.IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr2) }
    }
}

function Read-PasswordFromConsole {
    param(
        [string]$AccountLabel,
        [string]$Username
    )

    Write-Host ""
    Write-Host ">>> Input Password Baru untuk Akun '$Username' ($AccountLabel)" -ForegroundColor Cyan
    Write-Host "    (Karakter disembunyikan, minimal 6 karakter, tidak pernah disimpan di log/config)" -ForegroundColor Gray

    while ($true) {
        $pw1 = Read-Host -Prompt "    Masukkan Password '$Username'" -AsSecureString
        if ($null -eq $pw1 -or $pw1.Length -lt 6) {
            Write-Host "    [PERINGATAN] Password minimal 6 karakter. Silakan ulangi." -ForegroundColor Yellow
            continue
        }
        $pw2 = Read-Host -Prompt "    Ulangi Password   '$Username'" -AsSecureString
        if (-not (Test-SecureStringsEqual -First $pw1 -Second $pw2)) {
            Write-Host "    [PERINGATAN] Konfirmasi password tidak cocok. Silakan ulangi." -ForegroundColor Yellow
            continue
        }
        return $pw1
    }
}

# ==============================================================================
# MODUL 1A: PROVISIONING AKUN ADMIN KANTOR (Admin) TANPA MENYENTUH AKUN VM
# ==============================================================================
function Invoke-AdminAccountProvisioning {
    param(
        [PSObject]$Config,
        [securestring]$AdminPassword = $null,
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    $admCfg = $Config.admin_account
    if ($null -eq $admCfg -or $admCfg.ensure_admin_user_exists -ne $true) {
        return
    }

    $targetAdmin = $admCfg.username
    if ($null -eq $targetAdmin -or $targetAdmin.Trim() -eq "") { return }

    $adminGroup = Get-LocalGroupNameBySid -SidString "S-1-5-32-544"
    $existing   = Get-LocalUser -Name $targetAdmin -ErrorAction SilentlyContinue

    if ($null -eq $existing) {
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Akan membuat akun Administrator khusus '$targetAdmin' ($($admCfg.full_name)) di grup '$adminGroup'." "SIMULASI" $Callback
            Write-HardeningLog "[SIMULASI] Akun bawaan VM yang sedang login ('$env:USERNAME') tetap utuh dan tidak disentuh." "SIMULASI" $Callback
            return
        }

        $secPass = $AdminPassword
        if ($null -eq $secPass) {
            if ($null -eq $Callback) {
                $secPass = Read-PasswordFromConsole -AccountLabel "Administrator Kantor" -Username $targetAdmin
            } else {
                Write-HardeningLog "Pembuatan akun '$targetAdmin' dilewati karena password belum dimasukkan." "WARN" $Callback
                return
            }
        }

        try {
            # Batas resmi parameter -Description pada New-LocalUser adalah maksimal 48 karakter
            $admDesc = ""
            if ($null -ne $admCfg.description) { $admDesc = $admCfg.description.ToString().Trim() }
            if ($admDesc.Length -gt 48) { $admDesc = $admDesc.Substring(0, 48).Trim() }

            $params = @{
                Name                     = $targetAdmin
                Password                 = $secPass
                FullName                 = $admCfg.full_name
                Description              = $admDesc
                PasswordNeverExpires     = [bool]$admCfg.password_never_expires
                UserMayNotChangePassword = [bool]$admCfg.user_cannot_change_password
            }
            New-LocalUser @params | Out-Null
            Add-LocalGroupMember -Group $adminGroup -Member $targetAdmin -ErrorAction Stop
            Write-HardeningLog "Akun Administrator kantor '$targetAdmin' berhasil dibuat dan ditambahkan ke grup '$adminGroup'." "OK" $Callback
            Write-HardeningLog "Akun bawaan VM ('$env:USERNAME') tidak diubah dan tetap dapat digunakan sebagai cadangan." "INFO" $Callback
        } catch {
            Write-HardeningLog "Gagal membuat akun Administrator '$targetAdmin': $($_.Exception.Message)" "ERROR" $Callback
        }
    } else {
        Write-HardeningLog "Akun Administrator kantor '$targetAdmin' sudah ada (password lama dipertahankan)." "INFO" $Callback
        if (-not $DryRun) {
            Add-LocalGroupMember -Group $adminGroup -Member $targetAdmin -ErrorAction SilentlyContinue
        }
    }
}

# ==============================================================================
# MODUL 1B: HARDENING AKUN OPERATOR (STANDARD USER & BLOKIR INSTALASI)
# ==============================================================================
function Invoke-OperatorAccountHardening {
    param(
        [PSObject]$Config,
        [securestring]$AdminPassword = $null,
        [securestring]$OperatorPassword = $null,
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    Write-HardeningLog "Modul: Provisioning Akun Kantor (Admin & Operator) & Blokir Instalasi" "SECTION" $Callback

    # 0. Siapkan akun Administrator khusus kantor (misal Admin) tanpa mengubah akun bawaan VM
    Invoke-AdminAccountProvisioning -Config $Config -AdminPassword $AdminPassword -DryRun:$DryRun -Callback $Callback

    $opCfg = $Config.operator_account
    if ($null -eq $opCfg) {
        Write-HardeningLog "Konfigurasi operator_account tidak ditemukan, dilewati." "WARN" $Callback
        return
    }

    $targetUser  = $opCfg.username
    $adminGroup  = Get-LocalGroupNameBySid -SidString "S-1-5-32-544"
    $usersGroup  = Get-LocalGroupNameBySid -SidString "S-1-5-32-545"

    # 1. Pastikan akun Operator ada (jika diaktifkan di config)
    if ($opCfg.ensure_operator_user_exists -eq $true -and $targetUser -ne "") {
        $existingUser = Get-LocalUser -Name $targetUser -ErrorAction SilentlyContinue
        if ($null -eq $existingUser) {
            if ($DryRun) {
                Write-HardeningLog "[SIMULASI] Akan membuat akun lokal standar '$targetUser' di grup '$usersGroup' (password diminta interaktif)." "SIMULASI" $Callback
            } else {
                $secPass = $OperatorPassword
                if ($null -eq $secPass) {
                    if ($null -eq $Callback) {
                        $secPass = Read-PasswordFromConsole -AccountLabel "Standard User / Operator" -Username $targetUser
                    } else {
                        Write-HardeningLog "Pembuatan akun '$targetUser' dilewati karena password belum dimasukkan." "WARN" $Callback
                    }
                }

                if ($null -ne $secPass) {
                    try {
                        # Batas resmi parameter -Description pada New-LocalUser adalah maksimal 48 karakter
                        $opDesc = ""
                        if ($null -ne $opCfg.description) { $opDesc = $opCfg.description.ToString().Trim() }
                        if ($opDesc.Length -gt 48) { $opDesc = $opDesc.Substring(0, 48).Trim() }

                        $params = @{
                            Name                     = $targetUser
                            Password                 = $secPass
                            FullName                 = $opCfg.full_name
                            Description              = $opDesc
                            PasswordNeverExpires     = [bool]$opCfg.password_never_expires
                            UserMayNotChangePassword = [bool]$opCfg.user_cannot_change_password
                        }
                        New-LocalUser @params | Out-Null
                        Add-LocalGroupMember -Group $usersGroup -Member $targetUser -ErrorAction SilentlyContinue
                        Write-HardeningLog "Akun Operator '$targetUser' berhasil dibuat sebagai Standard User." "OK" $Callback
                    } catch {
                        Write-HardeningLog "Gagal membuat akun '$targetUser': $($_.Exception.Message)" "ERROR" $Callback
                    }
                }
            }
        } else {
            Write-HardeningLog "Akun '$targetUser' sudah ada di sistem (password lama dipertahankan)." "INFO" $Callback
        }
    }

    # 2. Pastikan akun Operator BUKAN anggota Administrators (tidak boleh menurunkan akun Admin yang sedang dipakai!)
    if ($opCfg.enforce_standard_user_only -eq $true -and $targetUser -ne "") {
        if ($env:USERNAME -ieq $targetUser) {
            Write-HardeningLog "Keamanan: Anda sedang login sebagai '$targetUser'. Penghapusan dari grup $adminGroup dilewati agar tidak mengunci diri sendiri." "WARN" $Callback
        } else {
            $existingUser = Get-LocalUser -Name $targetUser -ErrorAction SilentlyContinue
            if ($null -ne $existingUser) {
                $adminMembers = Get-LocalGroupMember -Group $adminGroup -ErrorAction SilentlyContinue
                $isInAdmin = $false
                foreach ($m in $adminMembers) {
                    if ($m.Name -match "(^|\\)$([regex]::Escape($targetUser))$") {
                        $isInAdmin = $true
                    }
                }

                if ($isInAdmin) {
                    if ($DryRun) {
                        Write-HardeningLog "[SIMULASI] Akan menghapus '$targetUser' dari grup '$adminGroup'." "SIMULASI" $Callback
                    } else {
                        try {
                            Remove-LocalGroupMember -Group $adminGroup -Member $targetUser -ErrorAction Stop
                            Write-HardeningLog "Akun '$targetUser' dihapus dari grup '$adminGroup' (sekarang Standard User)." "OK" $Callback
                        } catch {
                            Write-HardeningLog "Gagal menghapus '$targetUser' dari grup '$adminGroup': $($_.Exception.Message)" "ERROR" $Callback
                        }
                    }
                } else {
                    Write-HardeningLog "Terverifikasi: Akun '$targetUser' sudah berstatus Standard User (bukan $adminGroup)." "OK" $Callback
                }

                # Pastikan masuk grup Users
                if (-not $DryRun) {
                    Add-LocalGroupMember -Group $usersGroup -Member $targetUser -ErrorAction SilentlyContinue
                }
            }
        }
    }

    # 3. Cegah privilege escalation via Windows Installer (AlwaysInstallElevated = 0)
    #    Catatan v2.2.0: DisableMSI=1 dinonaktifkan secara default agar akun Service (Split-Token UAC)
    #    bebas menginstal file .msi dengan klik 2x. Akun Operator tetap terkunci oleh UAC + RestrictRun.
    $msiHklm = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"
    $msiHkcu = "HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer"

    if ($DryRun) {
        $msiMsg = if ($opCfg.disable_msi_for_non_admins -eq $true) { "DisableMSI = 1" } else { "Hapus DisableMSI (Service bebas install .msi)" }
        Write-HardeningLog "[SIMULASI] Set AlwaysInstallElevated = 0 & $msiMsg" "SIMULASI" $Callback
    } else {
        if (-not (Test-Path $msiHklm)) { New-Item -Path $msiHklm -Force | Out-Null }
        if (-not (Test-Path $msiHkcu)) { New-Item -Path $msiHkcu -Force | Out-Null }

        Set-ItemProperty -Path $msiHklm -Name "AlwaysInstallElevated" -Value 0 -Type DWord -Force
        Set-ItemProperty -Path $msiHkcu -Name "AlwaysInstallElevated" -Value 0 -Type DWord -Force

        if ($opCfg.disable_msi_for_non_admins -eq $true) {
            Set-ItemProperty -Path $msiHklm -Name "DisableMSI" -Value 1 -Type DWord -Force
            Write-HardeningLog "Kebijakan Windows Installer diterapkan (AlwaysInstallElevated=0, DisableMSI=1)." "OK" $Callback
        } else {
            Remove-ItemProperty -Path $msiHklm -Name "DisableMSI" -ErrorAction SilentlyContinue
            Write-HardeningLog "Kebijakan Windows Installer diterapkan (AlwaysInstallElevated=0, DisableMSI dibersihkan agar akun Service bebas install .msi)." "OK" $Callback
        }
    }

    # 4. Kebijakan Berbasis Role Operator (Blokir CMD, Blokir Regedit, Ekstensi File, Strict App Whitelist / RestrictRun)
    #    Diterapkan ke SELURUH akun lokal non-built-in ber-Role Operator (akun Service tetap bebas 100%!)
    Invoke-ApplyOperatorPolicyToAllOperators -Config $Config -DryRun:$DryRun -Callback $Callback
}

# ==============================================================================
# FUNGSI ROLE-BASED: TERAPKAN KEBIJAKAN KE SEMUA AKUN BER-ROLE OPERATOR
# ==============================================================================
function Get-AllOperatorRoleUsernames {
    param([PSObject]$Config)

    $adminGroup   = Get-LocalGroupNameBySid -SidString "S-1-5-32-544"
    $adminMembers = @()
    try {
        $adminMembers = @(Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop | ForEach-Object { $_.Name })
    } catch {}

    $targets = @()
    $applyAll = $true
    if ($null -ne $Config.operator_account -and $null -ne $Config.operator_account.apply_policy_to_all_operators) {
        $applyAll = [bool]$Config.operator_account.apply_policy_to_all_operators
    }

    if ($applyAll) {
        $allUsers = Get-LocalUser -ErrorAction SilentlyContinue
        foreach ($u in $allUsers) {
            $sidStr = if ($null -ne $u.SID) { $u.SID.Value } else { "" }
            $isBuiltIn = ($sidStr -match "-(500|501|503|504)$" -or $u.Name -in @("Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount"))
            if ($isBuiltIn) { continue }

            $isAdm = $false
            foreach ($am in $adminMembers) {
                if ($am -match "(^|\\)$([regex]::Escape($u.Name))$") { $isAdm = $true; break }
            }
            if (-not $isAdm) {
                $targets += $u.Name
            }
        }
    } elseif ($null -ne $Config.operator_account -and $Config.operator_account.username -ne "") {
        $targets += $Config.operator_account.username
    }

    return $targets
}

function Invoke-ApplyOperatorPolicyToAllOperators {
    param(
        [PSObject]$Config,
        [string]$OnlyUsername = "",
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    $opCfg = $Config.operator_account
    if ($null -eq $opCfg) { return }

    $doCmd       = ($opCfg.block_cmd_for_operator -eq $true)
    $doReg       = ($opCfg.block_regedit_for_operator -eq $true)
    $doExt       = ($opCfg.show_file_extensions_for_operator -eq $true)
    $doRestrict  = ($opCfg.strict_app_whitelist_for_operator -eq $true)
    $allowedExes = Get-OperatorAllowedExeNames -Config $Config

    if (-not ($doCmd -or $doReg -or $doExt -or $doRestrict)) { return }

    $targetUsers = if ($OnlyUsername -ne "") { @($OnlyUsername) } else { Get-AllOperatorRoleUsernames -Config $Config }
    if ($targetUsers.Count -eq 0) {
        Write-HardeningLog "Belum ada akun ber-Role Operator di sistem. Kebijakan profil Operator dilewati." "INFO" $Callback
        return
    }

    foreach ($uName in $targetUsers) {
        if ($env:USERNAME -ieq $uName) {
            Write-HardeningLog "Keamanan: Anda sedang login sebagai '$uName'. Pembatasan profil dilewati agar tidak memblokir sesi aktif." "WARN" $Callback
            continue
        }
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Terapkan kebijakan Role Operator pada '$uName': DisableCMD=$doCmd, DisableRegistryTools=$doReg, HideFileExt=0 ($doExt), RestrictRun=$doRestrict ($($allowedExes.Count) .exe)." "SIMULASI" $Callback
        } else {
            Invoke-OperatorUserHivePolicy -Username $uName -BlockCmd:$doCmd -BlockRegedit:$doReg -ShowFileExt:$doExt -StrictAppWhitelist:$doRestrict -AllowedExeNames $allowedExes -Callback $Callback
        }
    }

    # Terapkan juga Kernel SRP khusus folder profil akun ber-Role Operator (C:\Users\<Operator>\...)
    # sehingga Operator 100% tidak bisa menjalankan/install .exe/.msi dari Downloads/Desktop/AppData/Temp,
    # sementara akun Service (C:\Users\Service\...) tetap 100% BEBAS install .exe & .msi!
    Sync-OperatorProfileSrpRules -Config $Config -DryRun:$DryRun -Callback $Callback
}

# ==============================================================================
# FUNGSI KERNEL SRP KHUSUS PROFIL OPERATOR (SERVICE 100% TIDAK PERNAH TERKENA!)
# ==============================================================================
function Sync-OperatorProfileSrpRules {
    param(
        [PSObject]$Config,
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    $opCfg = $Config.operator_account
    $enableOpSrp = $true
    if ($null -ne $opCfg -and $null -ne $opCfg.block_operator_profile_srp) {
        $enableOpSrp = [bool]$opCfg.block_operator_profile_srp
    }

    $srpRoot  = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers"
    $srpPaths = Join-Path $srpRoot "0\Paths"

    # Hapus aturan global lama (%USERPROFILE%) yang dulu ikut memblokir akun Service
    if (-not $DryRun -and (Test-Path $srpPaths)) {
        Get-ChildItem -Path $srpPaths -ErrorAction SilentlyContinue | ForEach-Object {
            $desc = (Get-ItemProperty -Path $_.PSPath -Name "Description" -ErrorAction SilentlyContinue).Description
            if ($_.PSChildName -like "{b1000001-*" -or $_.PSChildName -like "{b2000000-*" -or ($null -ne $desc -and $desc -like "WCH:*")) {
                Remove-Item -Path $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    if (-not $enableOpSrp) {
        return
    }

    $opUsers = @(Get-AllOperatorRoleUsernames -Config $Config)
    if ($opUsers.Count -eq 0) {
        Write-HardeningLog "Kernel SRP Operator: belum ada akun ber-Role Operator di Windows." "INFO" $Callback
        return
    }

    if ($DryRun) {
        Write-HardeningLog "[SIMULASI] Terapkan Kernel SRP khusus folder profil Operator ($($opUsers -join ', ')) -> blokir .exe/.msi di Downloads, Desktop, Documents, AppData, Temp (akun Service tetap bebas 100%)." "SIMULASI" $Callback
        return
    }

    try {
        if (-not (Test-Path $srpRoot))  { New-Item -Path $srpRoot  -Force | Out-Null }
        if (-not (Test-Path $srpPaths)) { New-Item -Path $srpPaths -Force | Out-Null }

        Set-ItemProperty -Path $srpRoot -Name "DefaultLevel"        -Value 262144 -Type DWord -Force
        Set-ItemProperty -Path $srpRoot -Name "PolicyScope"         -Value 1      -Type DWord -Force
        Set-ItemProperty -Path $srpRoot -Name "TransparentEnabled"  -Value 1      -Type DWord -Force
        Set-ItemProperty -Path $srpRoot -Name "AuthenticodeEnabled" -Value 0      -Type DWord -Force

        $execTypes = @(
            "ADE","ADP","BAS","BAT","CHM","CMD","COM","CPL","CRT","EXE","HLP","HTA",
            "INF","INS","ISP","JS","JSE","MDB","MDE","MSC","MSI","MSP","MST","OCX",
            "PCD","PIF","PS1","REG","SCR","SHS","VB","VBE","VBS","WSC","WSF","WSH"
        )
        Set-ItemProperty -Path $srpRoot -Name "ExecutableTypes" -Value $execTypes -Type MultiString -Force

        $ruleSeq = 0
        foreach ($opName in $opUsers) {
            # Resolve folder profil nyata milik akun Operator (fallback: C:\Users\<Username>)
            $profDir = Join-Path "$env:SystemDrive\Users" $opName
            $uObj = Get-LocalUser -Name $opName -ErrorAction SilentlyContinue
            if ($null -ne $uObj -and $null -ne $uObj.SID) {
                $plKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$($uObj.SID.Value)"
                if (Test-Path $plKey) {
                    $piPath = (Get-ItemProperty -Path $plKey -Name "ProfileImagePath" -ErrorAction SilentlyContinue).ProfileImagePath
                    if (-not [string]::IsNullOrWhiteSpace($piPath)) { $profDir = $piPath.TrimEnd("\") }
                }
            }

            $blockedTargets = @(
                "$profDir\Downloads",
                "$profDir\Downloads\*",
                "$profDir\Desktop",
                "$profDir\Desktop\*",
                "$profDir\Documents",
                "$profDir\Documents\*",
                "$profDir\AppData\Local",
                "$profDir\AppData\Local\*",
                "$profDir\AppData\Roaming",
                "$profDir\AppData\Roaming\*"
            )

            foreach ($bt in $blockedTargets) {
                $ruleSeq++
                $guidStr = "{b2000000-0000-4000-8000-" + $ruleSeq.ToString("D12") + "}"
                $ruleKey = Join-Path $srpPaths $guidStr
                if (-not (Test-Path $ruleKey)) { New-Item -Path $ruleKey -Force | Out-Null }
                Set-ItemProperty -Path $ruleKey -Name "ItemData"    -Value $bt -Type ExpandString -Force
                Set-ItemProperty -Path $ruleKey -Name "SaferFlags"  -Value 0   -Type DWord -Force
                Set-ItemProperty -Path $ruleKey -Name "Description" -Value ("WCH: Blokir exe/msi profil Operator '{0}'" -f $opName) -Type String -Force
            }
        }

        Write-HardeningLog "Kernel SRP khusus profil Operator diterapkan ($ruleSeq aturan untuk: $($opUsers -join ', ')). Operator diblokir install .exe/.msi, akun Service tetap bebas 100%!" "OK" $Callback
    } catch {
        Write-HardeningLog "Gagal menerapkan Kernel SRP khusus profil Operator: $($_.Exception.Message)" "WARN" $Callback
    }
}

# ==============================================================================
# FUNGSI LEPAS PEMBATASAN OPERATOR DARI HIVE PROFIL (SAAT NAIK ROLE KE SERVICE)
# ==============================================================================
function Clear-OperatorUserHivePolicy {
    param(
        [Parameter(Mandatory = $true)][string]$Username,
        [scriptblock]$Callback = $null
    )

    $uObj = Get-LocalUser -Name $Username -ErrorAction SilentlyContinue
    if ($null -eq $uObj) { return }

    $sidStr       = $uObj.SID.Value
    $loadedPath   = "Registry::HKEY_USERS\$sidStr"
    $tempMountKey = "HKU\WCH_ClrOp"
    $mountedTemp  = $false
    $hiveRoot     = ""

    try {
        if (Test-Path $loadedPath) {
            $hiveRoot = $loadedPath
        } else {
            $profKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sidStr"
            if (Test-Path $profKey) {
                $pDir = (Get-ItemProperty -Path $profKey -Name "ProfileImagePath" -ErrorAction SilentlyContinue).ProfileImagePath
                $ntu  = if ($null -ne $pDir -and $pDir -ne "") { Join-Path $pDir "NTUSER.DAT" } else { "" }
                if ($ntu -ne "" -and (Test-Path $ntu)) {
                    $lp = Start-Process -FilePath "reg.exe" -ArgumentList @("load", $tempMountKey, "`"$ntu`"") -Wait -PassThru -WindowStyle Hidden
                    if ($lp.ExitCode -eq 0) {
                        $mountedTemp = $true
                        $hiveRoot = "Registry::HKEY_USERS\WCH_ClrOp"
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
            Write-HardeningLog "Pembatasan Operator (CMD, Regedit, RestrictRun) dilepas dari profil '$Username' (kini bebas penuh sebagai Service)." "OK" $Callback
        }
    } catch {
        Write-HardeningLog "Peringatan saat melepas kebijakan Operator pada '$Username': $($_.Exception.Message)" "WARN" $Callback
    } finally {
        if ($mountedTemp) {
            $unloaded = $false
            for ($try = 1; $try -le 3; $try++) {
                [GC]::Collect()
                [GC]::WaitForPendingFinalizers()
                Start-Sleep -Milliseconds 350
                $uProc = Start-Process -FilePath "reg.exe" -ArgumentList @("unload", $tempMountKey) -Wait -PassThru -WindowStyle Hidden
                if ($uProc.ExitCode -eq 0) { $unloaded = $true; break }
            }
            if (-not $unloaded) {
                Write-HardeningLog "Peringatan: reg unload hive '$Username' belum selesai bersih (akan dilepas saat restart)." "WARN" $Callback
            }
        }
    }
}

# ==============================================================================
# FUNGSI BANTU KUMPULKAN NAMA FILE .EXE DIIZINKAN UNTUK RESTRICT_RUN OPERATOR
# ==============================================================================
function Get-OperatorAllowedExeNames {
    param([PSObject]$Config)

    $seen = @{}
    $list = @()

    $addExe = {
        param([string]$raw)
        if ([string]::IsNullOrWhiteSpace($raw)) { return }
        $leaf = Split-Path -Leaf $raw.Trim()
        if ([string]::IsNullOrWhiteSpace($leaf)) { return }
        $low = $leaf.ToLower()
        if (-not $seen.ContainsKey($low)) {
            $seen[$low] = $true
            $list += $leaf
        }
    }

    # 1. Aplikasi bawaan Windows terpercaya dari config (Explorer, Printer, Calc, Notepad, Browser, dll.)
    if ($null -ne $Config.operator_account -and $null -ne $Config.operator_account.restrict_run_windows_essentials) {
        foreach ($wExe in @($Config.operator_account.restrict_run_windows_essentials)) {
            & $addExe ([string]$wExe)
        }
    } else {
        # Fallback aman bila config lama belum memuat daftar bawaan Windows
        foreach ($wExe in @("explorer.exe","chrome.exe","msedge.exe","notepad.exe","calc.exe","CalculatorApp.exe","mspaint.exe","SnippingTool.exe","rundll32.exe","dllhost.exe","splwow64.exe","printui.exe","PrintDialog.exe","ApplicationFrameHost.exe","ShellExperienceHost.exe","StartMenuExperienceHost.exe","SearchApp.exe","SearchHost.exe","SystemSettings.exe","LockApp.exe","sihost.exe","ctfmon.exe","RuntimeBroker.exe","conhost.exe","taskhostw.exe")) {
            & $addExe $wExe
        }
    }

    # 2. Seluruh aplikasi dari whitelisted_apps (Accurate, Office 2021, AnyDesk, Mindray D:\, dll.)
    if ($null -ne $Config.whitelisted_apps) {
        foreach ($app in @($Config.whitelisted_apps)) {
            if ($null -eq $app -or $null -eq $app.paths) { continue }
            foreach ($p in @($app.paths)) {
                & $addExe ([string]$p)
            }
        }
    }

    return $list
}

# ==============================================================================
# FUNGSI BANTU TERAPKAN KEBIJAKAN KHUSUS HIVE PROFIL OPERATOR (NTUSER.DAT / HKU)
# ==============================================================================
function Ensure-UserProfileExists {
    param(
        [string]$UserSid,
        [string]$Username
    )

    $profListKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$UserSid"
    if (Test-Path $profListKey) {
        $pPath = (Get-ItemProperty -Path $profListKey -Name "ProfileImagePath" -ErrorAction SilentlyContinue).ProfileImagePath
        if ($null -ne $pPath -and (Test-Path (Join-Path $pPath "NTUSER.DAT"))) {
            return $pPath
        }
    }

    # Panggil API resmi Windows userenv.dll CreateProfile agar folder profil & NTUSER.DAT terbuat
    # meskipun akun Operator belum pernah login sekali pun
    if (-not ("WchUserEnvNative" -as [type])) {
        $pinvoke = @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public class WchUserEnvNative {
    [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int CreateProfile(
        string pszUserSid,
        string pszUserName,
        [Out] StringBuilder pszProfilePath,
        uint cchProfilePath
    );
}
"@
        Add-Type -TypeDefinition $pinvoke -ErrorAction SilentlyContinue
    }

    $sb = New-Object System.Text.StringBuilder(260)
    $hr = [WchUserEnvNative]::CreateProfile($UserSid, $Username, $sb, [uint32]$sb.Capacity)
    if ($hr -eq 0 -and $sb.Length -gt 0) {
        return $sb.ToString()
    }

    # Cek ulang ProfileList jika profil baru saja terbuat
    if (Test-Path $profListKey) {
        return (Get-ItemProperty -Path $profListKey -Name "ProfileImagePath" -ErrorAction SilentlyContinue).ProfileImagePath
    }
    return ""
}

function Invoke-OperatorUserHivePolicy {
    param(
        [string]$Username,
        [switch]$BlockCmd,
        [switch]$BlockRegedit,
        [switch]$ShowFileExt,
        [switch]$StrictAppWhitelist,
        [string[]]$AllowedExeNames = @(),
        [scriptblock]$Callback = $null
    )

    $uObj = Get-LocalUser -Name $Username -ErrorAction SilentlyContinue
    if ($null -eq $uObj) {
        Write-HardeningLog "Profil akun '$Username' belum ditemukan di sistem. Kebijakan profil Operator dilewati." "WARN" $Callback
        return
    }

    $sidStr       = $uObj.SID.Value
    $loadedPath   = "Registry::HKEY_USERS\$sidStr"
    $tempMountKey = "HKU\WCH_TempOp"
    $mountedTemp  = $false
    $hiveRoot     = ""

    try {
        if (Test-Path $loadedPath) {
            $hiveRoot = $loadedPath
        } else {
            $profDir = Ensure-UserProfileExists -UserSid $sidStr -Username $Username
            $ntUser  = if ($profDir -ne "") { Join-Path $profDir "NTUSER.DAT" } else { "" }
            if ($ntUser -eq "" -or -not (Test-Path $ntUser)) {
                Write-HardeningLog "NTUSER.DAT milik '$Username' tidak dapat dimuat. Login sekali sebagai '$Username' lalu jalankan ulang modul Akun." "WARN" $Callback
                return
            }
            $loadProc = Start-Process -FilePath "reg.exe" -ArgumentList @("load", $tempMountKey, "`"$ntUser`"") -Wait -PassThru -WindowStyle Hidden
            if ($loadProc.ExitCode -ne 0) {
                Write-HardeningLog "Gagal mount hive NTUSER.DAT milik '$Username' (ExitCode=$($loadProc.ExitCode))." "WARN" $Callback
                return
            }
            $mountedTemp = $true
            $hiveRoot = "Registry::HKEY_USERS\WCH_TempOp"
        }

        if ($BlockCmd) {
            $cmdPol = Join-Path $hiveRoot "Software\Policies\Microsoft\Windows\System"
            if (-not (Test-Path $cmdPol)) { New-Item -Path $cmdPol -Force | Out-Null }
            Set-ItemProperty -Path $cmdPol -Name "DisableCMD" -Value 1 -Type DWord -Force
        }

        if ($BlockRegedit) {
            $regPol = Join-Path $hiveRoot "Software\Microsoft\Windows\CurrentVersion\Policies\System"
            if (-not (Test-Path $regPol)) { New-Item -Path $regPol -Force | Out-Null }
            Set-ItemProperty -Path $regPol -Name "DisableRegistryTools" -Value 1 -Type DWord -Force
        }

        if ($ShowFileExt) {
            $advPol = Join-Path $hiveRoot "Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
            if (-not (Test-Path $advPol)) { New-Item -Path $advPol -Force | Out-Null }
            Set-ItemProperty -Path $advPol -Name "HideFileExt" -Value 0 -Type DWord -Force
        }

        # Strict Application Whitelist (RestrictRun) KHUSUS profil Operator:
        # Hanya .exe bawaan Windows terpercaya + daftar Whitelist App (Accurate, Office, AnyDesk, Mindray D:\, dll.)
        # yang boleh dibuka oleh Operator. Aplikasi lain (notepad++.exe, game, dll.) langsung ditolak.
        $expPolPath = Join-Path $hiveRoot "Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
        $restrictSubKey = Join-Path $expPolPath "RestrictRun"

        if ($StrictAppWhitelist -and $AllowedExeNames.Count -gt 0) {
            if (-not (Test-Path $expPolPath)) { New-Item -Path $expPolPath -Force | Out-Null }
            Set-ItemProperty -Path $expPolPath -Name "RestrictRun" -Value 1 -Type DWord -Force

            if (Test-Path $restrictSubKey) {
                Remove-Item -Path $restrictSubKey -Recurse -Force -ErrorAction SilentlyContinue
            }
            New-Item -Path $restrictSubKey -Force | Out-Null

            $idx = 1
            foreach ($exeName in $AllowedExeNames) {
                $cleanExe = $exeName.ToString().Trim()
                if ($cleanExe -ne "") {
                    New-ItemProperty -Path $restrictSubKey -Name ([string]$idx) -Value $cleanExe -PropertyType String -Force | Out-Null
                    $idx++
                }
            }
            Write-HardeningLog "Strict App Whitelist (RestrictRun) diterapkan untuk '$Username': $($AllowedExeNames.Count) file .exe diizinkan (termasuk bawaan Windows & Whitelist App). Aplikasi lain diblokir!" "OK" $Callback
        } else {
            if (Test-Path $expPolPath) {
                Remove-ItemProperty -Path $expPolPath -Name "RestrictRun" -ErrorAction SilentlyContinue
            }
            if (Test-Path $restrictSubKey) {
                Remove-Item -Path $restrictSubKey -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        Write-HardeningLog "Kebijakan khusus profil '$Username' diterapkan (Blokir CMD=$BlockCmd, Blokir Regedit=$BlockRegedit, Tampilkan Ekstensi=$ShowFileExt, RestrictRun=$StrictAppWhitelist). Akun Admin tetap bebas." "OK" $Callback
    } catch {
        Write-HardeningLog "Gagal menerapkan kebijakan profil '$Username': $($_.Exception.Message)" "WARN" $Callback
    } finally {
        if ($mountedTemp) {
            $unloaded = $false
            for ($try = 1; $try -le 3; $try++) {
                [GC]::Collect()
                [GC]::WaitForPendingFinalizers()
                Start-Sleep -Milliseconds 350
                $uProc = Start-Process -FilePath "reg.exe" -ArgumentList @("unload", $tempMountKey) -Wait -PassThru -WindowStyle Hidden
                if ($uProc.ExitCode -eq 0) { $unloaded = $true; break }
            }
            if (-not $unloaded) {
                Write-HardeningLog "Peringatan: reg unload hive '$Username' belum selesai bersih (akan dilepas saat restart)." "WARN" $Callback
            }
        }
    }
}

# ==============================================================================
# MODUL 2: HARDENING UAC (USER ACCOUNT CONTROL)
# ==============================================================================
function Invoke-UacHardening {
    param(
        [PSObject]$Config,
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    Write-HardeningLog "Modul: Hardening UAC (User Account Control)" "SECTION" $Callback
    $uac = $Config.uac_settings
    $uacPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"

    if ($DryRun) {
        Write-HardeningLog "[SIMULASI] Set UAC: EnableLUA=$($uac.enable_lua), AdminPrompt=$($uac.consent_prompt_behavior_admin), UserPrompt=$($uac.consent_prompt_behavior_user), SecureDesktop=$($uac.prompt_on_secure_desktop)" "SIMULASI" $Callback
        return
    }

    try {
        Set-ItemProperty -Path $uacPath -Name "EnableLUA"                  -Value ([int]$uac.enable_lua) -Type DWord -Force
        Set-ItemProperty -Path $uacPath -Name "ConsentPromptBehaviorAdmin" -Value ([int]$uac.consent_prompt_behavior_admin) -Type DWord -Force
        Set-ItemProperty -Path $uacPath -Name "ConsentPromptBehaviorUser"  -Value ([int]$uac.consent_prompt_behavior_user) -Type DWord -Force
        Set-ItemProperty -Path $uacPath -Name "PromptOnSecureDesktop"      -Value ([int]$uac.prompt_on_secure_desktop) -Type DWord -Force
        Write-HardeningLog "UAC berhasil diperketat (Standard User wajib password Admin di Secure Desktop)." "OK" $Callback
    } catch {
        Write-HardeningLog "Gagal mengatur UAC: $($_.Exception.Message)" "ERROR" $Callback
    }
}

# ==============================================================================
# MODUL 3: ANTI-RANSOMWARE & PROTEKSI EKSEKUSI SKRIP (WSH, SMBv1, AUTORUN, LLMNR)
# ==============================================================================
function Invoke-RansomwareAndScriptHardening {
    param(
        [PSObject]$Config,
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    Write-HardeningLog "Modul: Anti-Ransomware & Proteksi Skrip (WSH, SMBv1, AutoRun, LLMNR)" "SECTION" $Callback
    $rs = $Config.ransomware_and_scripts

    # 1. Nonaktifkan Windows Script Host (blokir .vbs, .vbe, .js, .jse, .wsf, .wsh)
    if ($rs.disable_wsh -eq $true) {
        $wshPath = "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings"
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Set $wshPath\Enabled = 0 (Blokir WSH / VBS / JS)" "SIMULASI" $Callback
        } else {
            if (-not (Test-Path $wshPath)) { New-Item -Path $wshPath -Force | Out-Null }
            Set-ItemProperty -Path $wshPath -Name "Enabled" -Value 0 -Type DWord -Force
            Write-HardeningLog "Windows Script Host (WSH) DINONAKTIFKAN (skrip .vbs/.js/.wsf diblokir)." "OK" $Callback
        }
    }

    # 2. Nonaktifkan protokol SMBv1 (vektor utama WannaCry/NotPetya)
    if ($rs.disable_smbv1 -eq $true) {
        $smbRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Nonaktifkan SMBv1 (Registry SMB1=0 & Set-SmbServerConfiguration)" "SIMULASI" $Callback
        } else {
            try {
                if (Get-Command Set-SmbServerConfiguration -ErrorAction SilentlyContinue) {
                    Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction SilentlyContinue
                }
                if (Test-Path $smbRegPath) {
                    Set-ItemProperty -Path $smbRegPath -Name "SMB1" -Value 0 -Type DWord -Force
                }
                Write-HardeningLog "Protokol SMBv1 berhasil dinonaktifkan (SMB2/SMB3 tetap aktif untuk sharing kantor)." "OK" $Callback
            } catch {
                Write-HardeningLog "Peringatan saat menonaktifkan SMBv1: $($_.Exception.Message)" "WARN" $Callback
            }
        }
    }

    # 3. Nonaktifkan AutoRun & AutoPlay di semua drive
    if ($rs.disable_autorun -eq $true) {
        $expPol = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Set $expPol NoDriveTypeAutoRun = 255, NoAutorun = 1" "SIMULASI" $Callback
        } else {
            if (-not (Test-Path $expPol)) { New-Item -Path $expPol -Force | Out-Null }
            Set-ItemProperty -Path $expPol -Name "NoDriveTypeAutoRun" -Value 255 -Type DWord -Force
            Set-ItemProperty -Path $expPol -Name "NoAutorun"          -Value 1   -Type DWord -Force
            Write-HardeningLog "AutoRun & AutoPlay dinonaktifkan di seluruh media." "OK" $Callback
        }
    }

    # 4. Nonaktifkan LLMNR (mencegah spoofing kredensial jaringan LAN)
    if ($rs.disable_llmnr -eq $true) {
        $dnsPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Set $dnsPol\EnableMulticast = 0 (Nonaktifkan LLMNR)" "SIMULASI" $Callback
        } else {
            if (-not (Test-Path $dnsPol)) { New-Item -Path $dnsPol -Force | Out-Null }
            Set-ItemProperty -Path $dnsPol -Name "EnableMulticast" -Value 0 -Type DWord -Force
            Write-HardeningLog "LLMNR berhasil dinonaktifkan." "OK" $Callback
        }
    }

    # 5. Tampilkan ekstensi file agar operator bisa mendeteksi ekstensi ganda (.pdf.exe)
    if ($rs.show_file_extensions -eq $true) {
        $advPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Set HideFileExt = 0 (Tampilkan ekstensi file di Explorer)" "SIMULASI" $Callback
        } else {
            if (Test-Path $advPath) {
                Set-ItemProperty -Path $advPath -Name "HideFileExt" -Value 0 -Type DWord -Force
                Write-HardeningLog "Ekstensi file ditampilkan di File Explorer (mencegah jebakan file .pdf.exe)." "OK" $Callback
            }
        }
    }

    # 6. PowerShell ExecutionPolicy (RemoteSigned = blokir skrip unduhan internet tanpa tanda tangan digital)
    if ($null -ne $rs.powershell_execution_policy -and $rs.powershell_execution_policy -ne "") {
        $pol = $rs.powershell_execution_policy
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Set-ExecutionPolicy -ExecutionPolicy $pol -Scope LocalMachine" "SIMULASI" $Callback
        } else {
            try {
                Set-ExecutionPolicy -ExecutionPolicy $pol -Scope LocalMachine -Force -ErrorAction Stop
                Write-HardeningLog "PowerShell ExecutionPolicy LocalMachine diatur ke '$pol'." "OK" $Callback
            } catch {
                # Saat dijalankan lewat .bat (-ExecutionPolicy Bypass), PowerShell tetap menulis LocalMachine
                # namun melempar PSSecurityException karena scope Process aktif. Cek apakah LocalMachine sudah berubah.
                $currentLm = Get-ExecutionPolicy -Scope LocalMachine -ErrorAction SilentlyContinue
                if ($currentLm -eq $pol) {
                    Write-HardeningLog "PowerShell ExecutionPolicy LocalMachine diatur ke '$pol' (terverifikasi)." "OK" $Callback
                } else {
                    Write-HardeningLog "ExecutionPolicy tidak diubah (mungkin dikelola GPO domain/lebih tinggi): $($_.Exception.Message)" "WARN" $Callback
                }
            }
        }
    }

    # 7. Software Restriction Policies (SRP): Opsional (Default v2.2.0 = false agar akun Service Split-Token UAC
    #    bebas menginstal .exe dari Downloads/Desktop/Temp; jika false, bersihkan sisa SRP lama secara otomatis!)
    $srpRoot  = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers"
    $srpPaths = Join-Path $srpRoot "0\Paths"

    if ($rs.block_user_folder_exe_srp -eq $true) {
        $blockedFolders = @(
            @{ Guid = "{b1000001-0000-4000-8000-000000000001}"; Path = "%USERPROFILE%\Downloads\*";      Desc = "WCH: Blokir eksekusi di Downloads" },
            @{ Guid = "{b1000001-0000-4000-8000-000000000002}"; Path = "%USERPROFILE%\Downloads\*\*";    Desc = "WCH: Blokir eksekusi di subfolder Downloads" },
            @{ Guid = "{b1000001-0000-4000-8000-000000000003}"; Path = "%USERPROFILE%\Desktop\*";        Desc = "WCH: Blokir eksekusi langsung di Desktop" },
            @{ Guid = "{b1000001-0000-4000-8000-000000000004}"; Path = "%LOCALAPPDATA%\*";               Desc = "WCH: Blokir aplikasi portable di LocalAppData" },
            @{ Guid = "{b1000001-0000-4000-8000-000000000005}"; Path = "%LOCALAPPDATA%\*\*";             Desc = "WCH: Blokir aplikasi user-scope di subfolder LocalAppData" },
            @{ Guid = "{b1000001-0000-4000-8000-000000000006}"; Path = "%LOCALAPPDATA%\Temp\*";          Desc = "WCH: Blokir eksekusi di folder Temp" },
            @{ Guid = "{b1000001-0000-4000-8000-000000000007}"; Path = "%APPDATA%\*";                    Desc = "WCH: Blokir aplikasi portable di AppData Roaming" },
            @{ Guid = "{b1000001-0000-4000-8000-000000000008}"; Path = "%APPDATA%\*\*";                  Desc = "WCH: Blokir aplikasi user-scope di subfolder AppData Roaming" }
        )

        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Terapkan SRP (PolicyScope=1): blokir .exe di Downloads, Desktop, AppData, Temp." "SIMULASI" $Callback
        } else {
            try {
                if (-not (Test-Path $srpRoot))  { New-Item -Path $srpRoot  -Force | Out-Null }
                if (-not (Test-Path $srpPaths)) { New-Item -Path $srpPaths -Force | Out-Null }

                Set-ItemProperty -Path $srpRoot -Name "DefaultLevel"        -Value 262144 -Type DWord -Force
                Set-ItemProperty -Path $srpRoot -Name "PolicyScope"         -Value 1      -Type DWord -Force
                Set-ItemProperty -Path $srpRoot -Name "TransparentEnabled"  -Value 1      -Type DWord -Force
                Set-ItemProperty -Path $srpRoot -Name "AuthenticodeEnabled" -Value 0      -Type DWord -Force

                $execTypes = @(
                    "ADE","ADP","BAS","BAT","CHM","CMD","COM","CPL","CRT","EXE","HLP","HTA",
                    "INF","INS","ISP","JS","JSE","MDB","MDE","MSC","MSI","MSP","MST","OCX",
                    "PCD","PIF","PS1","REG","SCR","SHS","VB","VBE","VBS","WSC","WSF","WSH"
                )
                Set-ItemProperty -Path $srpRoot -Name "ExecutableTypes" -Value $execTypes -Type MultiString -Force

                foreach ($bf in $blockedFolders) {
                    $ruleKey = Join-Path $srpPaths $bf.Guid
                    if (-not (Test-Path $ruleKey)) { New-Item -Path $ruleKey -Force | Out-Null }
                    Set-ItemProperty -Path $ruleKey -Name "ItemData"    -Value $bf.Path -Type ExpandString -Force
                    Set-ItemProperty -Path $ruleKey -Name "SaferFlags"  -Value 0        -Type DWord -Force
                    Set-ItemProperty -Path $ruleKey -Name "Description" -Value $bf.Desc -Type String -Force
                }
                Write-HardeningLog "Blokir eksekusi .exe/skrip di Downloads, Desktop, AppData & Temp (SRP) diterapkan." "OK" $Callback
            } catch {
                Write-HardeningLog "Gagal menerapkan SRP folder user: $($_.Exception.Message)" "WARN" $Callback
            }
        }
    } else {
        # Hapus HANYA aturan global lama (%USERPROFILE% / {b1000001-*}) agar tidak ikut memblokir akun Service,
        # sambil mempertahankan aturan Kernel SRP khusus profil Operator ({b2000000-*}) jika aktif!
        $opSrpActive = ($null -ne $Config.operator_account -and $Config.operator_account.block_operator_profile_srp -eq $true)
        if ($opSrpActive) {
            if (-not $DryRun -and (Test-Path $srpPaths)) {
                Get-ChildItem -Path $srpPaths -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like "{b1000001-*" } | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            }
        } elseif (Test-Path $srpRoot) {
            if ($DryRun) {
                Write-HardeningLog "[SIMULASI] Bersihkan SRP global ($srpRoot) agar akun Service bebas install .exe dari Downloads/Desktop/Temp." "SIMULASI" $Callback
            } else {
                Remove-Item -Path $srpRoot -Recurse -Force -ErrorAction SilentlyContinue
                Write-HardeningLog "SRP global HKLM dibersihkan agar akun Service (Split-Token UAC) bebas install .exe dari folder mana pun." "OK" $Callback
            }
        }
    }

    # 8. Kunci Layar Otomatis saat Idle (Auto Screen Lock)
    $lockSecs = 0
    if ($null -ne $rs.screen_lock_timeout_seconds) {
        $lockSecs = [int]$rs.screen_lock_timeout_seconds
    }
    if ($lockSecs -gt 0) {
        $sysPol = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        $mins   = [math]::Round($lockSecs / 60, 1)
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Set Auto Screen Lock (InactivityTimeoutSecs = $lockSecs detik / $mins menit)" "SIMULASI" $Callback
        } else {
            try {
                if (-not (Test-Path $sysPol)) { New-Item -Path $sysPol -Force | Out-Null }
                Set-ItemProperty -Path $sysPol -Name "InactivityTimeoutSecs" -Value $lockSecs -Type DWord -Force
                Write-HardeningLog "Auto Screen Lock diatur ke $lockSecs detik ($mins menit idle otomatis terkunci)." "OK" $Callback
            } catch {
                Write-HardeningLog "Gagal mengatur Auto Screen Lock: $($_.Exception.Message)" "WARN" $Callback
            }
        }
    }

    # 9. Kunci Folder Toolkit dengan NTFS ACL (Hanya SYSTEM & Administrators; Operator dilarang baca/ubah)
    if ($rs.lock_toolkit_folder_acl -eq $true) {
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Kunci NTFS ACL folder '$script:ToolkitRoot' hanya untuk SYSTEM & Administrators (Operator: Access Denied)." "SIMULASI" $Callback
        } else {
            try {
                & icacls.exe $script:ToolkitRoot /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    Write-HardeningLog "Folder toolkit '$script:ToolkitRoot' dikunci dengan NTFS ACL (hanya SYSTEM & Administrators; Operator tidak bisa mengakses)." "OK" $Callback
                } else {
                    Write-HardeningLog "Peringatan saat mengunci ACL folder toolkit (icacls ExitCode=$LASTEXITCODE)." "WARN" $Callback
                }
            } catch {
                Write-HardeningLog "Gagal mengunci ACL folder toolkit: $($_.Exception.Message)" "WARN" $Callback
            }
        }
    }
}

# ==============================================================================
# MODUL 4: HARDENING MACRO & PROTECTED VIEW MICROSOFT OFFICE 2021
# ==============================================================================
function Invoke-Office2021Hardening {
    param(
        [PSObject]$Config,
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    Write-HardeningLog "Modul: Keamanan Macro & Protected View Microsoft Office 2021" "SECTION" $Callback
    $off = $Config.office_2021_security
    if ($null -eq $off) { return }

    $ver  = $off.office_version
    $apps = @($off.apps)

    foreach ($app in $apps) {
        $roots = @(
            "HKLM:\SOFTWARE\Policies\Microsoft\Office\$ver\$app\Security",
            "HKCU:\Software\Policies\Microsoft\Office\$ver\$app\Security"
        )

        foreach ($secPath in $roots) {
            $pvPath = Join-Path $secPath "ProtectedView"
            if ($DryRun) {
                Write-HardeningLog "[SIMULASI] Terapkan kebijakan Macro & ProtectedView pada $secPath" "SIMULASI" $Callback
                continue
            }

            try {
                if (-not (Test-Path $secPath)) { New-Item -Path $secPath -Force | Out-Null }
                if (-not (Test-Path $pvPath))  { New-Item -Path $pvPath  -Force | Out-Null }

                if ($off.block_macros_from_internet -eq $true) {
                    Set-ItemProperty -Path $secPath -Name "blockcontentexecutionfrominternet" -Value 1 -Type DWord -Force
                }
                if ($null -ne $off.vba_warnings_level) {
                    # 2 = Nonaktifkan semua macro dengan notifikasi (aman untuk template Excel/Accurate lokal)
                    Set-ItemProperty -Path $secPath -Name "vbawarnings" -Value ([int]$off.vba_warnings_level) -Type DWord -Force
                }
                if ($off.protected_view_internet -eq $true) {
                    Set-ItemProperty -Path $pvPath -Name "DisableInternetFilesInPV" -Value 0 -Type DWord -Force
                }
                if ($off.protected_view_attachments -eq $true) {
                    Set-ItemProperty -Path $pvPath -Name "DisableAttachmentsInPV" -Value 0 -Type DWord -Force
                }
                if ($off.protected_view_unsafe_locations -eq $true) {
                    Set-ItemProperty -Path $pvPath -Name "DisableUnsafeLocationsInPV" -Value 0 -Type DWord -Force
                }
            } catch {
                Write-HardeningLog "Peringatan saat mengatur kebijakan Office ($secPath): $($_.Exception.Message)" "WARN" $Callback
            }
        }
    }

    if (-not $DryRun) {
        Write-HardeningLog "Kebijakan Macro & Protected View Office 2021 ($($apps -join ', ')) berhasil diterapkan." "OK" $Callback
    }
}

# ==============================================================================
# MODUL 5: WINDOWS DEFENDER CFA, PUA, WHITELIST APLIKASI & EDITION-AWARE ASR
# ==============================================================================
function Invoke-DefenderAndWhitelistHardening {
    param(
        [PSObject]$Config,
        [PSObject]$SysInfo,
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    Write-HardeningLog "Modul: Windows Defender Ransomware Protection & Whitelist Aplikasi" "SECTION" $Callback

    if (-not (Get-Command Set-MpPreference -ErrorAction SilentlyContinue)) {
        Write-HardeningLog "Cmdlet Windows Defender (Set-MpPreference) tidak tersedia. Dilewati dengan aman." "WARN" $Callback
        return
    }

    $winDefend = Get-Service -Name "WinDefend" -ErrorAction SilentlyContinue
    if ($null -eq $winDefend -or $winDefend.Status -ne "Running") {
        Write-HardeningLog "Layanan Windows Defender tidak aktif (kemungkinan memakai antivirus pihak ketiga). Modul Defender dilewati." "WARN" $Callback
        return
    }

    $rs = $Config.ransomware_and_scripts

    # 1. Aktifkan PUA Protection (blokir adware/bundler installer)
    if ($rs.defender_pua_protection -eq $true) {
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Set-MpPreference -PUAProtection Enabled" "SIMULASI" $Callback
        } else {
            try {
                Set-MpPreference -PUAProtection Enabled -ErrorAction Stop
                Write-HardeningLog "Windows Defender PUA Protection (Anti-Adware) diaktifkan." "OK" $Callback
            } catch {
                Write-HardeningLog "Tidak dapat mengubah PUAProtection (cek Tamper Protection): $($_.Exception.Message)" "WARN" $Callback
            }
        }
    }

    # 2. Controlled Folder Access (Ransomware Protection) + Whitelist Accurate, Office 2021, AnyDesk
    $cfaMode = $rs.defender_controlled_folder_access_mode
    if ($null -ne $cfaMode -and $cfaMode -ne "" -and $cfaMode -ne "Disabled") {
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Set-MpPreference -EnableControlledFolderAccess $cfaMode" "SIMULASI" $Callback
        } else {
            try {
                Set-MpPreference -EnableControlledFolderAccess $cfaMode -ErrorAction Stop
                Write-HardeningLog "Controlled Folder Access (Proteksi Folder Anti-Ransomware) diatur ke: $cfaMode." "OK" $Callback
            } catch {
                Write-HardeningLog "Gagal mengaktifkan Controlled Folder Access (cek Tamper Protection/izin Defender): $($_.Exception.Message)" "WARN" $Callback
            }
        }

        # Daftarkan whitelist aplikasi dari config.json agar Accurate, Office 2021, dan AnyDesk tidak diblokir CFA
        $addedCount = 0
        foreach ($app in $Config.whitelisted_apps) {
            if ($app.allow_defender_cfa -ne $true) { continue }
            foreach ($exePath in $app.paths) {
                $existsLabel = "Belum terinstal - tetap didaftarkan"
                if (Test-Path $exePath) { $existsLabel = "Ditemukan" }

                if ($DryRun) {
                    Write-HardeningLog "[SIMULASI] Whitelist CFA: $($app.name) -> $exePath ($existsLabel)" "SIMULASI" $Callback
                } else {
                    try {
                        Add-MpPreference -ControlledFolderAccessAllowedApplications $exePath -ErrorAction Stop
                        $addedCount++
                        Write-HardeningLog "Whitelist CFA ditambahkan: $exePath ($existsLabel)" "INFO" $Callback
                    } catch {
                        Write-HardeningLog "Gagal menambah whitelist CFA untuk ${exePath}: $($_.Exception.Message)" "WARN" $Callback
                    }
                }
            }
        }
        if (-not $DryRun) {
            Write-HardeningLog "Total $addedCount path aplikasi (Accurate, Office 2021, AnyDesk) didaftarkan ke whitelist CFA." "OK" $Callback
        }
    }

    # 3. Edition-Aware Attack Surface Reduction (ASR) Rules
    $asrMode = $rs.defender_asr_pro_only_mode
    if ($SysInfo.IsHomeEdition) {
        Write-HardeningLog "Edition-Aware: Windows Home terdeteksi ($($SysInfo.EditionID)). Aturan Defender ASR khusus Pro/Enterprise dilewati dengan aman." "INFO" $Callback
    } elseif ($null -ne $asrMode -and $asrMode -ne "" -and $asrMode -ne "Disabled") {
        # 4 aturan ASR yang aman untuk PC client kantor (Office & LSASS)
        $asrGuids = @(
            "D4F940AB-401B-4EFC-AADC-AD5F3C50688A", # Blokir aplikasi Office membuat child process
            "3B576869-A4EC-4529-8536-B80A7769E899", # Blokir aplikasi Office membuat file executable
            "92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B", # Blokir panggilan Win32 API dari macro Office
            "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2"  # Blokir pencurian kredensial dari LSASS
        )
        $asrActions = @()
        foreach ($g in $asrGuids) { $asrActions += $asrMode }

        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Terapkan 4 aturan Defender ASR (Khusus Windows Pro+) dengan mode: $asrMode" "SIMULASI" $Callback
        } else {
            try {
                Add-MpPreference -AttackSurfaceReductionRules_Ids $asrGuids -AttackSurfaceReductionRules_Actions $asrActions -ErrorAction Stop
                Write-HardeningLog "Edition-Aware (Windows Pro+): 4 aturan Defender ASR diterapkan dalam mode '$asrMode'." "OK" $Callback
            } catch {
                Write-HardeningLog "Aturan Defender ASR dilewati (membutuhkan Defender Enterprise/kebijakan lokal): $($_.Exception.Message)" "WARN" $Callback
            }
        }
    }
}

# ==============================================================================
# MODUL 6: HARDENING WINDOWS FIREWALL & WHITELIST PORT/APLIKASI KANTOR
# ==============================================================================
function Invoke-FirewallHardening {
    param(
        [PSObject]$Config,
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    Write-HardeningLog "Modul: Windows Firewall & Pengecualian Aplikasi (Accurate, Office 2021, AnyDesk)" "SECTION" $Callback
    $fw = $Config.firewall
    if ($null -eq $fw) { return }

    if ($DryRun) {
        Write-HardeningLog "[SIMULASI] Aktifkan Firewall Domain/Private/Public (Inbound=Block, Outbound=Allow)" "SIMULASI" $Callback
        Write-HardeningLog "[SIMULASI] Terapkan aturan grup '$script:FirewallGroup' untuk SMB 445, Accurate 3050, AnyDesk 7070, dan aplikasi whitelist." "SIMULASI" $Callback
        if ($null -ne $fw.custom_rules) {
            foreach ($cr in @($fw.custom_rules)) {
                if ($null -eq $cr -or ($null -ne $cr.enabled -and $cr.enabled -eq $false)) { continue }
                Write-HardeningLog "[SIMULASI] Custom Rule '$($cr.name)': $($cr.action) $($cr.direction) $($cr.protocol) Port=$($cr.port) IP=$($cr.remote_ip)" "SIMULASI" $Callback
            }
        }
        return
    }

    try {
        # 1. Aktifkan semua profil Firewall
        if ($fw.enable_all_profiles -eq $true) {
            Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True `
                -DefaultInboundAction $fw.default_inbound_action `
                -DefaultOutboundAction $fw.default_outbound_action -ErrorAction Stop
            Write-HardeningLog "Windows Firewall aktif di seluruh profil (Inbound=$($fw.default_inbound_action), Outbound=$($fw.default_outbound_action))." "OK" $Callback
        }

        # 2. Bersihkan aturan lama buatan toolkit ini agar idempoten (tidak duplikat)
        Get-NetFirewallRule -Group $script:FirewallGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue

        # 3. Blokir Inbound SMB Port 445 (mencegah penyebaran ransomware lateral antar PC client)
        if ($fw.block_inbound_smb_445 -eq $true) {
            New-NetFirewallRule -DisplayName "WCH - Block Inbound SMB 445" `
                -Group $script:FirewallGroup -Direction Inbound -Protocol TCP -LocalPort 445 `
                -Action Block -Profile Any -ErrorAction Stop | Out-Null
            Write-HardeningLog "Aturan Firewall: Blokir Inbound SMB TCP 445 ditambahkan (Outbound akses file server tetap lancar)." "OK" $Callback
        }

        # 4. Izinkan Port Accurate Firebird (TCP 3050)
        if ($fw.allow_accurate_firebird_port_3050 -eq $true) {
            New-NetFirewallRule -DisplayName "WCH - Allow Accurate Firebird 3050 (Outbound)" `
                -Group $script:FirewallGroup -Direction Outbound -Protocol TCP -RemotePort 3050 `
                -Action Allow -Profile Domain, Private -ErrorAction Stop | Out-Null
            New-NetFirewallRule -DisplayName "WCH - Allow Accurate Firebird 3050 (Inbound Lokal)" `
                -Group $script:FirewallGroup -Direction Inbound -Protocol TCP -LocalPort 3050 `
                -Action Allow -Profile Domain, Private -ErrorAction Stop | Out-Null
            Write-HardeningLog "Aturan Firewall: Port Accurate Firebird TCP 3050 diizinkan pada jaringan Domain/Private." "OK" $Callback
        }

        # 5. Izinkan Port AnyDesk (TCP/UDP 7070) agar remote support teknisi tetap aman
        if ($fw.allow_anydesk_port_7070 -eq $true) {
            New-NetFirewallRule -DisplayName "WCH - Allow AnyDesk Direct TCP 7070" `
                -Group $script:FirewallGroup -Direction Inbound -Protocol TCP -LocalPort 7070 `
                -Action Allow -Profile Any -ErrorAction Stop | Out-Null
            New-NetFirewallRule -DisplayName "WCH - Allow AnyDesk Discovery UDP 7070" `
                -Group $script:FirewallGroup -Direction Inbound -Protocol UDP -LocalPort 7070 `
                -Action Allow -Profile Any -ErrorAction Stop | Out-Null
            Write-HardeningLog "Aturan Firewall: Port AnyDesk 7070 (TCP/UDP) diizinkan." "OK" $Callback
        }

        # 6. Buat aturan pengecualian program untuk aplikasi yang sudah terinstal
        $appRules = 0
        foreach ($app in $Config.whitelisted_apps) {
            if ($app.allow_firewall -ne $true) { continue }
            foreach ($exePath in $app.paths) {
                if (Test-Path $exePath) {
                    $fileName = Split-Path -Leaf $exePath
                    New-NetFirewallRule -DisplayName ("WCH - Allow App {0} ({1})" -f $app.name, $fileName) `
                        -Group $script:FirewallGroup -Direction Outbound -Program $exePath `
                        -Action Allow -Profile Any -ErrorAction SilentlyContinue | Out-Null
                    $appRules++
                }
            }
        }
        Write-HardeningLog "Aturan Firewall aplikasi selesai ($appRules program terinstal didaftarkan di grup '$script:FirewallGroup')." "OK" $Callback

        # 7. Terapkan aturan IP & Port Whitelist / Preset dari config.json / config.local.json
        #    Mendukung Direction: Inbound | Outbound | Both (In+Out)
        #    Mendukung Protocol : TCP | UDP | TCP+UDP | ICMPv4 | Any
        $customApplied = 0
        if ($null -ne $fw.custom_rules) {
            foreach ($cr in @($fw.custom_rules)) {
                if ($null -eq $cr) { continue }
                if ($null -ne $cr.enabled -and $cr.enabled -eq $false) { continue }

                $rName = "Rule"
                if ($null -ne $cr.name -and $cr.name.ToString().Trim() -ne "") { $rName = $cr.name.ToString().Trim() }

                $rDirRaw = "Outbound"
                if ($null -ne $cr.direction -and $cr.direction.ToString().Trim() -match "^(Inbound|Outbound|Both)$") {
                    $rDirRaw = $cr.direction.ToString().Trim()
                }
                $dirList = if ($rDirRaw -ieq "Both") { @("Inbound", "Outbound") } else { @($rDirRaw) }

                $rProtoRaw = "TCP"
                if ($null -ne $cr.protocol -and $cr.protocol.ToString().Trim() -match "^(TCP|UDP|TCP\+UDP|ICMPv4|Any)$") {
                    $rProtoRaw = $cr.protocol.ToString().Trim()
                }
                $protoList = if ($rProtoRaw -ieq "TCP+UDP") { @("TCP", "UDP") } else { @($rProtoRaw) }

                $rAction = "Allow"
                if ($null -ne $cr.action -and $cr.action.ToString().Trim() -match "^(Allow|Block)$") {
                    $rAction = $cr.action.ToString().Trim()
                }

                $rPortRaw = "Any"
                if ($null -ne $cr.port -and $cr.port.ToString().Trim() -ne "") {
                    $rPortRaw = $cr.port.ToString().Trim()
                }

                $rIpRaw = "Any"
                if ($null -ne $cr.remote_ip -and $cr.remote_ip.ToString().Trim() -ne "") {
                    $rIpRaw = $cr.remote_ip.ToString().Trim()
                }

                foreach ($oneDir in $dirList) {
                    foreach ($oneProto in $protoList) {
                        $suffixParts = @()
                        if ($dirList.Count -gt 1)   { $suffixParts += $oneDir }
                        if ($protoList.Count -gt 1) { $suffixParts += $oneProto }
                        $dispSuffix = if ($suffixParts.Count -gt 0) { " [$($suffixParts -join '/')]" } else { "" }

                        $ruleParams = @{
                            DisplayName = ("WCH - Rule: {0}{1}" -f $rName, $dispSuffix)
                            Group       = $script:FirewallGroup
                            Direction   = $oneDir
                            Protocol    = $oneProto
                            Action      = $rAction
                            Profile     = "Any"
                            ErrorAction = "Stop"
                        }

                        if ($rIpRaw -ine "Any") {
                            $ipList = @($rIpRaw -split "[\r\n,]+" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
                            if ($ipList.Count -gt 0) {
                                $ruleParams["RemoteAddress"] = $ipList
                            }
                        }

                        if (($oneProto -ieq "TCP" -or $oneProto -ieq "UDP") -and $rPortRaw -ine "Any") {
                            $portList = @($rPortRaw -split "[\r\n,]+" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
                            if ($portList.Count -gt 0) {
                                if ($oneDir -ieq "Inbound") {
                                    $ruleParams["LocalPort"] = $portList
                                } else {
                                    $ruleParams["RemotePort"] = $portList
                                }
                            }
                        }

                        try {
                            New-NetFirewallRule @ruleParams | Out-Null
                            $customApplied++
                            Write-HardeningLog "Firewall Rule '$rName'$dispSuffix diterapkan ($rAction $oneDir $oneProto Port=$rPortRaw IP=$rIpRaw)." "OK" $Callback
                        } catch {
                            Write-HardeningLog "Gagal menerapkan Firewall Rule '$rName'$dispSuffix : $($_.Exception.Message)" "WARN" $Callback
                        }
                    }
                }
            }
        }
        if ($customApplied -gt 0) {
            Write-HardeningLog "Total $customApplied aturan Firewall aktif di grup '$script:FirewallGroup'." "OK" $Callback
        }
    } catch {
        Write-HardeningLog "Gagal menerapkan beberapa aturan Windows Firewall: $($_.Exception.Message)" "ERROR" $Callback
    }
}

# ==============================================================================
# FUNGSI ORKESTRATOR UTAMA (DIPANGGIL OLEH CLI MAUPUN GUI)
# ==============================================================================
function Invoke-HardeningAll {
    param(
        [string]$ConfigFilePath,
        [switch]$DryRun,
        [switch]$ForceServer,
        [string[]]$SkipModules = @(),
        [string]$OverrideUsbMode = "",
        [string]$OverrideChromeMode = "",
        [ValidateSet("Merge", "Replace")]
        [string]$ListApplyMode = "Merge",
        [securestring]$AdminPassword = $null,
        [securestring]$OperatorPassword = $null,
        [scriptblock]$Callback = $null
    )

    $logFile = Initialize-HardeningLogFile -Prefix "hardening"
    Write-HardeningLog "Memulai Windows 10/11 Client Security Hardening Toolkit" "SECTION" $Callback
    Write-HardeningLog "File Log Audit : $logFile" "INFO" $Callback
    Write-HardeningLog "File Konfigurasi: $ConfigFilePath" "INFO" $Callback
    $localCfgFile = Get-LocalConfigPath -BaseConfigPath $ConfigFilePath
    if (Test-Path $localCfgFile) {
        Write-HardeningLog "Override Lokal  : $localCfgFile (Dual JSON AKTIF - menimpa config.json)" "INFO" $Callback
    } else {
        Write-HardeningLog "Override Lokal  : Tidak ada (menggunakan nilai default config.json)" "INFO" $Callback
    }

    if ($DryRun) {
        Write-HardeningLog "MODE SIMULASI (DRY-RUN) AKTIF - Tidak ada perubahan permanen yang ditulis ke sistem!" "SIMULASI" $Callback
    }

    # 1. Validasi sistem & edisi Windows
    $sysInfo = Get-SystemEnvironmentInfo
    Write-HardeningLog "Komputer  : $($sysInfo.ComputerName) | Device ID: $($sysInfo.DeviceId) | User: $($sysInfo.CurrentUser)" "INFO" $Callback
    Write-HardeningLog "Hardware  : CPU=$($sysInfo.CpuSummary) | RAM=$($sysInfo.RamText) | Disk C=$($sysInfo.DiskCSummary) | IP=$($sysInfo.PrimaryIp) | MAC=$($sysInfo.PrimaryMac)" "INFO" $Callback
    Write-HardeningLog "Sistem OS : $($sysInfo.OsFamily) (Build $($sysInfo.BuildNumber)) | Edisi: $($sysInfo.EditionID) [$($sysInfo.EditionCategory)]" "INFO" $Callback
    if ($sysInfo.IsVirtualBox) {
        Write-HardeningLog "Lingkungan VirtualBox terdeteksi -> Mode aman VirtualBox aktif (Guest Additions & jaringan tetap terlindungi)." "INFO" $Callback
    }

    if (-not $DryRun -and -not $sysInfo.IsAdmin) {
        Write-HardeningLog "DITOLAK: Skrip wajib dijalankan sebagai Administrator (Run as Administrator)." "ERROR" $Callback
        return $false
    }

    # Baca config.json
    try {
        $config = Get-HardeningConfig -Path $ConfigFilePath
    } catch {
        Write-HardeningLog "Gagal membaca config.json: $($_.Exception.Message)" "ERROR" $Callback
        return $false
    }

    # Tolak Windows Server sesuai spesifikasi (dikecualikan untuk server)
    if ($sysInfo.IsServer -and -not $ForceServer -and ($config.general.allow_on_server_os -ne $true)) {
        Write-HardeningLog "DITOLAK: Terdeteksi Windows Server (ProductType=$($sysInfo.ProductType)). Toolkit ini khusus komputer client kantor, bukan server!" "ERROR" $Callback
        return $false
    }

    if ($sysInfo.BuildNumber -lt 10240 -and $sysInfo.BuildNumber -gt 0) {
        Write-HardeningLog "DITOLAK: Versi Windows di bawah Windows 10 (Build $($sysInfo.BuildNumber)) tidak didukung." "ERROR" $Callback
        return $false
    }

    # 2. Backup Disiplin (Fail-Safe: wajib berhasil sebelum menulis perubahan)
    $backupOk = Invoke-PreHardeningBackup -Config $config -Reason "Otomatis sebelum Apply Hardening ($ListApplyMode)" -DryRun:$DryRun -Callback $Callback
    if (-not $backupOk) {
        return $false
    }

    # 3. Jalankan modul satu per satu sesuai config & SkipModules
    $mods = $config.modules

    if ($mods.enable_operator_account_hardening -eq $true -and ($SkipModules -notcontains "operator")) {
        Invoke-OperatorAccountHardening -Config $config -AdminPassword $AdminPassword -OperatorPassword $OperatorPassword -DryRun:$DryRun -Callback $Callback
    } else {
        Write-HardeningLog "Modul Akun Kantor (Admin & Operator) dilewati." "INFO" $Callback
    }

    if ($mods.enable_uac_hardening -eq $true -and ($SkipModules -notcontains "uac")) {
        Invoke-UacHardening -Config $config -DryRun:$DryRun -Callback $Callback
    } else {
        Write-HardeningLog "Modul UAC dilewati." "INFO" $Callback
    }

    if ($mods.enable_ransomware_script_protection -eq $true -and ($SkipModules -notcontains "ransomware")) {
        Invoke-RansomwareAndScriptHardening -Config $config -DryRun:$DryRun -Callback $Callback
    } else {
        Write-HardeningLog "Modul Anti-Ransomware & Skrip dilewati." "INFO" $Callback
    }

    if ($mods.enable_office_macro_hardening -eq $true -and ($SkipModules -notcontains "office")) {
        Invoke-Office2021Hardening -Config $config -DryRun:$DryRun -Callback $Callback
    } else {
        Write-HardeningLog "Modul Office 2021 Macro dilewati." "INFO" $Callback
    }

    if ($mods.enable_defender_cfa -eq $true -and ($SkipModules -notcontains "defender")) {
        Invoke-DefenderAndWhitelistHardening -Config $config -SysInfo $sysInfo -DryRun:$DryRun -Callback $Callback
    } else {
        Write-HardeningLog "Modul Windows Defender CFA dilewati." "INFO" $Callback
    }

    if ($mods.enable_firewall_hardening -eq $true -and ($SkipModules -notcontains "firewall")) {
        Invoke-FirewallHardening -Config $config -DryRun:$DryRun -Callback $Callback
    } else {
        Write-HardeningLog "Modul Windows Firewall dilewati." "INFO" $Callback
    }

    # 4. Modul USB Storage & Transfer File HP/MTP (memanggil fungsi dari usb_control.ps1)
    $script:ActiveHardeningCallback = $Callback
    if ($mods.enable_usb_control -eq $true -and ($SkipModules -notcontains "usb")) {
        Write-HardeningLog "Modul: Kontrol USB Storage & Transfer File HP (MTP/WPD)" "SECTION" $Callback
        $usbMode = $config.usb_storage.mode
        if ($OverrideUsbMode -ne "") { $usbMode = $OverrideUsbMode }
        $blockMtp = $true
        if ($null -ne $config.usb_storage.block_wpd_mobile_mtp) {
            $blockMtp = [bool]$config.usb_storage.block_wpd_mobile_mtp
        }
        $usbLogBridge = {
            param($msg, $lvl)
            Write-HardeningLog -Message $msg -Level $lvl -Callback $script:ActiveHardeningCallback
        }
        Set-UsbStoragePolicy -Mode $usbMode -BlockMobileMtp:$blockMtp -DryRun:$DryRun -LogCallback $usbLogBridge | Out-Null
    } else {
        Write-HardeningLog "Modul Kontrol USB Storage dilewati." "INFO" $Callback
    }

    # 5. Modul Kebijakan Google Chrome & Edge (memanggil fungsi dari chrome_policy.ps1)
    if ($mods.enable_chrome_policy -eq $true -and ($SkipModules -notcontains "chrome")) {
        Write-HardeningLog "Modul: Kebijakan Google Chrome & Edge (Mode Simpan: $ListApplyMode)" "SECTION" $Callback
        $chromeCfgCopy = $config.chrome_policy
        if ($OverrideChromeMode -ne "") {
            $chromeCfgCopy.mode = $OverrideChromeMode
        }
        $chromeLogBridge = {
            param($msg, $lvl)
            Write-HardeningLog -Message $msg -Level $lvl -Callback $script:ActiveHardeningCallback
        }
        Set-ChromePolicy -ChromeConfig $chromeCfgCopy -ApplyMode $ListApplyMode -DryRun:$DryRun -LogCallback $chromeLogBridge | Out-Null
    } else {
        Write-HardeningLog "Modul Kebijakan Google Chrome dilewati." "INFO" $Callback
    }

    # 6. Modul OpenSSH Server (Remote Admin IT - memanggil fungsi dari ssh_control.ps1)
    # Dijalankan SETELAH Invoke-FirewallHardening agar aturan Firewall SSH tidak ikut terhapus saat reset grup Firewall.
    if ($mods.enable_openssh_server -eq $true -and ($SkipModules -notcontains "ssh")) {
        Write-HardeningLog "Modul: OpenSSH Server (Remote Service IT)" "SECTION" $Callback
        if ($null -ne $config.openssh_server) {
            $fallbackAdm = "Service"
            if ($null -ne $config.admin_account -and $null -ne $config.admin_account.username) {
                $fallbackAdm = $config.admin_account.username
            }
            $sshLogBridge = {
                param($msg, $lvl)
                Write-HardeningLog -Message $msg -Level $lvl -Callback $script:ActiveHardeningCallback
            }
            Set-SshServerPolicy -SshConfig $config.openssh_server -FallbackAdminUser $fallbackAdm -DryRun:$DryRun -LogCallback $sshLogBridge | Out-Null
        } else {
            Write-HardeningLog "Bagian 'openssh_server' tidak ditemukan di config.json, dilewati." "WARN" $Callback
        }
    } else {
        Write-HardeningLog "Modul OpenSSH Server dilewati." "INFO" $Callback
    }

    # 7. Edition-Aware Group Policy Refresh (Khusus Windows Pro/Enterprise/Education)
    Write-HardeningLog "Tahap Akhir: Sinkronisasi Kebijakan Sistem" "SECTION" $Callback
    if ($sysInfo.IsHomeEdition) {
        Write-HardeningLog "Edition-Aware: Windows Home terdeteksi -> gpupdate dilewati dengan aman (semua Registry Policy tetap aktif)." "INFO" $Callback
    } else {
        if ($DryRun) {
            Write-HardeningLog "[SIMULASI] Jalankan gpupdate /target:computer /force (Khusus Windows Pro+)" "SIMULASI" $Callback
        } else {
            try {
                Write-HardeningLog "Menjalankan gpupdate /target:computer /force (Windows Pro+)..." "INFO" $Callback
                $gp = Start-Process -FilePath "gpupdate.exe" -ArgumentList "/target:computer /force" -Wait -PassThru -WindowStyle Hidden
                if ($gp.ExitCode -eq 0) {
                    Write-HardeningLog "Sinkronisasi Group Policy selesai." "OK" $Callback
                } else {
                    Write-HardeningLog "gpupdate selesai dengan kode keluar $($gp.ExitCode) (tidak fatal)." "WARN" $Callback
                }
            } catch {
                Write-HardeningLog "Peringatan gpupdate: $($_.Exception.Message)" "WARN" $Callback
            }
        }
    }

    Write-HardeningLog "SELESAI! Seluruh proses hardening telah selesai dijalankan. Log tersimpan di: $logFile" "OK" $Callback
    Write-HardeningLog "Disarankan melakukan Restart/Log-off agar seluruh kebijakan Explorer, USB, dan UAC berlaku optimal." "INFO" $Callback
    return $true
}

# ==============================================================================
# EKSEKUSI LANGSUNG JIKA DIJALANKAN SEBAGAI SKRIP MANDIRI (BUKAN DOT-SOURCED)
# ==============================================================================
if ($MyInvocation.InvocationName -ne '.') {
    $runConfigPath = $script:ApplyCliConfigPath
    if ($runConfigPath -eq "") {
        $runConfigPath = Join-Path $script:ToolkitRoot "config.json"
    }

    $result = Invoke-HardeningAll -ConfigFilePath $runConfigPath `
        -DryRun:$script:ApplyCliDryRun `
        -ForceServer:$script:ApplyCliForceServer `
        -SkipModules $script:ApplyCliSkipModules `
        -OverrideUsbMode $script:ApplyCliOverrideUsbMode `
        -OverrideChromeMode $script:ApplyCliOverrideChromeMode `
        -ListApplyMode $script:ApplyCliListApplyMode `
        -AdminPassword $script:ApplyCliAdminPassword `
        -OperatorPassword $script:ApplyCliOperatorPassword `
        -Callback $script:ApplyCliLogCallback

    if (-not $result) {
        exit 1
    }
}
