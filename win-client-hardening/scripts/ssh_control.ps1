<#
.SYNOPSIS
    Modul OpenSSH Server (Remote Admin IT) untuk Windows 10/11 (Pro & Home).
.DESCRIPTION
    Menginstal, mengaktifkan, dan mengamankan fitur resmi Windows OpenSSH Server
    agar tim IT dapat mengelola komputer client secara remote lewat SSH/SCP dari Linux/Ubuntu.

    Pengamanan yang diterapkan:
      1. Install OpenSSH.Server~~~~0.0.1.0 (berjalan di Windows 10/11 Home & Pro).
      2. Mengaktifkan layanan sshd (Automatic) dan mengatur default shell ke PowerShell.
      3. Menanamkan blok konfigurasi terkelola di bagian atas C:\ProgramData\ssh\sshd_config:
         - AllowUsers dibatasi hanya akun IT (huruf kecil sesuai standar Win32-OpenSSH),
           sehingga akun Operator otomatis ditolak login SSH.
         - PubkeyAuthentication aktif + dukungan PasswordAuthentication (default aktif untuk
           awal praktik, dengan pengaman anti-lockout bila authorized_public_keys masih kosong).
      4. Mengatur file C:\ProgramData\ssh\administrators_authorized_keys dengan ACL NTFS ketat
         (hanya SYSTEM & Administrators berbasis SID, aman untuk Windows EN & ID).
      5. Validasi konfigurasi lewat sshd.exe -t sebelum restart layanan (otomatis batal jika invalid).
      6. Membatasi Firewall TCP port 22 hanya dari sumber IP/subnet terpercaya (default LocalSubnet)
         di dalam grup 'WinClientHardening' dan menonaktifkan rule bawaan OpenSSH yang terlalu terbuka.
.EXAMPLE
    .\ssh_control.ps1 -Action Status
    .\ssh_control.ps1 -Action Apply
    .\ssh_control.ps1 -Action Disable
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("Apply", "Disable", "Status")]
    [string]$Action = "Status",

    [Parameter(Mandatory = $false)]
    [string]$ConfigPath = "",

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

# ==============================================================================
# KONSTANTA OPENSSH WINDOWS
# ==============================================================================
$script:SshProgramDataDir  = Join-Path $env:ProgramData "ssh"
$script:SshConfigFile      = Join-Path $script:SshProgramDataDir "sshd_config"
$script:SshAdminKeysFile   = Join-Path $script:SshProgramDataDir "administrators_authorized_keys"
$script:SshExePath         = Join-Path $env:SystemRoot "System32\OpenSSH\sshd.exe"
$script:SshRegKey          = "HKLM:\SOFTWARE\OpenSSH"
$script:SshFirewallGroup   = "WinClientHardening"
$script:SshFirewallPrefix  = "WCH - Allow OpenSSH Server"
$script:SshMarkerBegin     = "# >>> BEGIN WinClientHardening SSH >>>"
$script:SshMarkerEnd       = "# <<< END WinClientHardening SSH <<<"

# ==============================================================================
# FUNGSI BANTU LOGGING INTERNAL
# ==============================================================================
function Write-SshLog {
    param(
        [string]$Message,
        [ValidateSet("INFO", "OK", "WARN", "ERROR", "SIMULASI")]
        [string]$Level = "INFO",
        [scriptblock]$LogCallback = $null
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $lvlTag    = $Level.PadRight(8)
    $line      = "[$timestamp] [$lvlTag] [SSH   ] $Message"

    if ($null -ne $LogCallback) {
        & $LogCallback "[SSH   ] $Message" $Level
    } else {
        $color = "Gray"
        switch ($Level) {
            "OK"       { $color = "Green" }
            "WARN"     { $color = "Yellow" }
            "ERROR"    { $color = "Red" }
            "SIMULASI" { $color = "Cyan" }
            default    { $color = "White" }
        }
        Write-Host $line -ForegroundColor $color
    }
}

# ==============================================================================
# FUNGSI CEK ADMINISTRATOR
# ==============================================================================
function Test-SshIsAdmin {
    try {
        $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

# ==============================================================================
# FUNGSI BANTU BERSIHKAN BLOK KONFIGURASI TERKELOLA DI SSHD_CONFIG
# ==============================================================================
function Remove-ManagedSshConfigBlock {
    param([string]$Content)

    if ([string]::IsNullOrEmpty($Content)) { return "" }
    $beginEsc = [regex]::Escape($script:SshMarkerBegin)
    $endEsc   = [regex]::Escape($script:SshMarkerEnd)
    $pattern  = "(?s)$beginEsc.*?$endEsc(\r?\n)?"
    $cleaned  = [regex]::Replace($Content, $pattern, "")
    return $cleaned.TrimStart("`r", "`n")
}

# ==============================================================================
# FUNGSI CEK STATUS OPENSSH SERVER SAAT INI
# ==============================================================================
function Get-SshServerStatus {
    <#
    .SYNOPSIS
        Memeriksa status instalasi, layanan sshd, dan kebijakan OpenSSH Server saat ini.
    #>
    $svc = Get-Service -Name "sshd" -ErrorAction SilentlyContinue
    $isInstalled   = ($null -ne $svc) -or (Test-Path $script:SshExePath)
    $serviceStatus = "NotInstalled"
    $startType     = "None"

    if ($null -ne $svc) {
        $serviceStatus = $svc.Status.ToString()
        try {
            $cimSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='sshd'" -ErrorAction SilentlyContinue
            if ($null -ne $cimSvc) { $startType = $cimSvc.StartMode }
        } catch {
            $startType = "Unknown"
        }
    }

    $isHardened = $false
    $authLabel  = "Default"
    if (Test-Path $script:SshConfigFile) {
        $raw = Get-Content -Path $script:SshConfigFile -Raw -ErrorAction SilentlyContinue
        if ($null -ne $raw -and $raw -match [regex]::Escape($script:SshMarkerBegin)) {
            $isHardened = $true
            if ($raw -match "(?m)^PasswordAuthentication\s+no\s*$") {
                $authLabel = "Key Only"
            } else {
                $authLabel = "Password + Key"
            }
        }
    }

    $fwRule = Get-NetFirewallRule -Group $script:SshFirewallGroup -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -like "$script:SshFirewallPrefix*" }
    $hasFwRule = ($null -ne $fwRule)

    $label = "Belum Terinstal"
    if ($isInstalled) {
        if ($serviceStatus -eq "Running") {
            if ($isHardened) {
                $label = "Aktif ($authLabel)"
            } else {
                $label = "Aktif (Belum Hardened)"
            }
        } else {
            $label = "Terinstal (Nonaktif)"
        }
    }

    return New-Object PSObject -Property @{
        IsInstalled   = $isInstalled
        ServiceStatus = $serviceStatus
        StartType     = $startType
        IsHardened    = $isHardened
        AuthLabel     = $authLabel
        HasFwRule     = $hasFwRule
        Label         = $label
    }
}

# ==============================================================================
# FUNGSI UTAMA TERAPKAN & HARDENING OPENSSH SERVER
# ==============================================================================
function Set-SshServerPolicy {
    <#
    .SYNOPSIS
        Menginstal (bila belum ada), mengaktifkan, dan melakukan hardening OpenSSH Server.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [PSObject]$SshConfig,

        [Parameter(Mandatory = $false)]
        [string]$FallbackAdminUser = "ITAdmin",

        [Parameter(Mandatory = $false)]
        [switch]$DryRun,

        [Parameter(Mandatory = $false)]
        [scriptblock]$LogCallback = $null
    )

    if (-not $DryRun -and -not (Test-SshIsAdmin)) {
        Write-SshLog "Gagal: Diperlukan hak akses Administrator untuk mengatur OpenSSH Server." "ERROR" $LogCallback
        return $false
    }

    $port = 22
    if ($null -ne $SshConfig.port -and [int]$SshConfig.port -gt 0 -and [int]$SshConfig.port -le 65535) {
        $port = [int]$SshConfig.port
    }

    # Kumpulkan daftar user yang diizinkan (WAJIB huruf kecil untuk Win32-OpenSSH)
    $rawUsers = @()
    if ($null -ne $SshConfig.allowed_users -and @($SshConfig.allowed_users).Count -gt 0) {
        $rawUsers = @($SshConfig.allowed_users)
    } elseif ($FallbackAdminUser -ne "") {
        $rawUsers = @($FallbackAdminUser)
    }

    $normalizedUsers = @()
    foreach ($u in $rawUsers) {
        if ($null -eq $u) { continue }
        $cleanU = $u.ToString().Trim().ToLowerInvariant()
        if ($cleanU -eq "") { continue }
        if ($cleanU -match "\s") {
            $normalizedUsers += ('"{0}"' -f $cleanU)
        } else {
            $normalizedUsers += $cleanU
        }
    }

    # Kumpulkan daftar sumber IP/subnet Firewall
    $allowedSources = @("LocalSubnet")
    if ($null -ne $SshConfig.allowed_sources -and @($SshConfig.allowed_sources).Count -gt 0) {
        $tmpSrc = @($SshConfig.allowed_sources | ForEach-Object { $_.ToString().Trim() } | Where-Object { $_ -ne "" })
        if ($tmpSrc.Count -gt 0) {
            $allowedSources = $tmpSrc
        }
    }

    # Kumpulkan SSH Public Keys valid dari config.json
    $validKeys = @()
    if ($null -ne $SshConfig.authorized_public_keys) {
        foreach ($k in @($SshConfig.authorized_public_keys)) {
            if ($null -eq $k) { continue }
            $tk = $k.ToString().Trim()
            if ($tk -ne "" -and $tk -notmatch "^#") {
                $validKeys += $tk
            }
        }
    }

    $allowPwAuth = $true
    if ($null -ne $SshConfig.allow_password_auth) {
        $allowPwAuth = [bool]$SshConfig.allow_password_auth
    }

    if ($DryRun) {
        $st = Get-SshServerStatus
        if (-not $st.IsInstalled) {
            Write-SshLog "[SIMULASI] Akan menginstal OpenSSH.Server~~~~0.0.1.0 (fitur resmi Windows)." "SIMULASI" $LogCallback
        } else {
            Write-SshLog "[SIMULASI] OpenSSH Server sudah terinstal (Status: $($st.ServiceStatus))." "SIMULASI" $LogCallback
        }
        Write-SshLog "[SIMULASI] Aktifkan service 'sshd' (Automatic) & atur DefaultShell ke PowerShell." "SIMULASI" $LogCallback
        Write-SshLog "[SIMULASI] Hardening sshd_config: Port=$port, AllowUsers=$($normalizedUsers -join ' '), PasswordAuth=$allowPwAuth, PublicKeys=$($validKeys.Count)." "SIMULASI" $LogCallback
        Write-SshLog "[SIMULASI] Batasi Firewall TCP $port hanya dari: $($allowedSources -join ', ')." "SIMULASI" $LogCallback
        return $true
    }

    try {
        # 1. Pastikan OpenSSH Server terinstal
        $svc = Get-Service -Name "sshd" -ErrorAction SilentlyContinue
        if ($null -eq $svc) {
            Write-SshLog "OpenSSH Server belum terinstal. Memasang fitur resmi OpenSSH.Server~~~~0.0.1.0 (memerlukan internet)..." "INFO" $LogCallback
            $cap = Get-WindowsCapability -Online -ErrorAction Stop | Where-Object { $_.Name -like "OpenSSH.Server*" } | Select-Object -First 1
            if ($null -eq $cap) {
                Write-SshLog "Paket OpenSSH.Server tidak ditemukan pada Windows ini. Pastikan terhubung internet / Windows Update aktif." "ERROR" $LogCallback
                return $false
            }
            if ($cap.State -ne "Installed") {
                Add-WindowsCapability -Online -Name $cap.Name -ErrorAction Stop | Out-Null
            }
            $svc = Get-Service -Name "sshd" -ErrorAction SilentlyContinue
            if ($null -eq $svc) {
                Write-SshLog "Instalasi selesai namun layanan 'sshd' belum muncul. Coba restart komputer lalu ulangi." "ERROR" $LogCallback
                return $false
            }
            Write-SshLog "OpenSSH Server ($($cap.Name)) berhasil diinstal." "OK" $LogCallback
        } else {
            Write-SshLog "OpenSSH Server sudah terinstal di sistem." "INFO" $LogCallback
        }

        # 2. Aktifkan layanan sshd terlebih dahulu agar C:\ProgramData\ssh\sshd_config terbentuk otomatis
        Set-Service -Name "sshd" -StartupType Automatic -ErrorAction Stop
        if ($svc.Status -ne "Running") {
            Start-Service -Name "sshd" -ErrorAction Stop
            Start-Sleep -Seconds 2
        }

        # Tunggu sshd_config terbentuk (maksimal 10 detik)
        $waitCount = 0
        while (-not (Test-Path $script:SshConfigFile) -and $waitCount -lt 10) {
            Start-Sleep -Seconds 1
            $waitCount++
        }
        if (-not (Test-Path $script:SshConfigFile)) {
            Write-SshLog "File konfigurasi $script:SshConfigFile tidak ditemukan setelah sshd dijalankan." "ERROR" $LogCallback
            return $false
        }

        # 3. Atur DefaultShell OpenSSH ke PowerShell (opsional, direkomendasikan)
        if ($SshConfig.default_shell_powershell -eq $true) {
            $psPath = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
            if (Test-Path $psPath) {
                if (-not (Test-Path $script:SshRegKey)) {
                    New-Item -Path $script:SshRegKey -Force | Out-Null
                }
                Set-ItemProperty -Path $script:SshRegKey -Name "DefaultShell" -Value $psPath -Type String -Force
                Write-SshLog "DefaultShell OpenSSH diatur ke Windows PowerShell ($psPath)." "OK" $LogCallback
            }
        }

        # 4. Kelola file administrators_authorized_keys (jika ada public key di config.json)
        $hasExistingKeyFile = $false
        if (Test-Path $script:SshAdminKeysFile) {
            $existingKeyLines = @(Get-Content -Path $script:SshAdminKeysFile -ErrorAction SilentlyContinue |
                ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" -and $_ -notmatch "^#" })
            if ($existingKeyLines.Count -gt 0) {
                $hasExistingKeyFile = $true
            }
        }

        if ($validKeys.Count -gt 0) {
            if (-not (Test-Path $script:SshProgramDataDir)) {
                New-Item -Path $script:SshProgramDataDir -ItemType Directory -Force | Out-Null
            }
            $keyContent = ($validKeys -join "`r`n") + "`r`n"
            [System.IO.File]::WriteAllText($script:SshAdminKeysFile, $keyContent, (New-Object System.Text.UTF8Encoding($false)))

            # Atur ACL NTFS ketat sesuai syarat wajib Win32-OpenSSH:
            # HANYA NT AUTHORITY\SYSTEM (S-1-5-18) dan BUILTIN\Administrators (S-1-5-32-544)
            & icacls.exe $script:SshAdminKeysFile /reset | Out-Null
            & icacls.exe $script:SshAdminKeysFile /inheritance:r /grant "*S-1-5-18:(F)" /grant "*S-1-5-32-544:(F)" | Out-Null
            $hasExistingKeyFile = $true
            Write-SshLog "$($validKeys.Count) SSH Public Key ditulis ke $script:SshAdminKeysFile dengan izin NTFS ketat (SYSTEM & Administrators)." "OK" $LogCallback
        }

        # Pengaman anti-lockout: jangan matikan PasswordAuthentication jika belum ada SSH Public Key sama sekali
        if (-not $allowPwAuth -and -not $hasExistingKeyFile) {
            Write-SshLog "PENGAMAN ANTI-LOCKOUT: allow_password_auth=false tetapi belum ada SSH Public Key di config.json maupun administrators_authorized_keys. PasswordAuthentication tetap diaktifkan sementara agar akses IT tidak terkunci." "WARN" $LogCallback
            $allowPwAuth = $true
        }

        # 5. Terapkan blok konfigurasi hardening di BAGIAN ATAS sshd_config (sebelum blok 'Match Group administrators')
        $originalContent = Get-Content -Path $script:SshConfigFile -Raw -Encoding UTF8
        $baseContent     = Remove-ManagedSshConfigBlock -Content $originalContent

        $pwValue = "yes"
        if (-not $allowPwAuth) { $pwValue = "no" }

        $managedLines = @(
            $script:SshMarkerBegin,
            "# Dikelola otomatis oleh Windows Client Security Hardening Toolkit",
            "Port $port",
            "PubkeyAuthentication yes",
            "PasswordAuthentication $pwValue",
            "PermitEmptyPasswords no",
            "MaxAuthTries 4"
        )
        if ($normalizedUsers.Count -gt 0) {
            $managedLines += ("AllowUsers " + ($normalizedUsers -join " "))
        }
        $managedLines += $script:SshMarkerEnd

        $newContent = ($managedLines -join "`r`n") + "`r`n`r`n" + $baseContent

        # Simpan backup sementara di memori & tulis file baru (UTF-8 tanpa BOM)
        [System.IO.File]::WriteAllText($script:SshConfigFile, $newContent, (New-Object System.Text.UTF8Encoding($false)))

        # Validasi sintaks sshd_config dengan sshd.exe -t sebelum restart layanan
        if (Test-Path $script:SshExePath) {
            $testOut = & $script:SshExePath -t 2>&1
            if ($LASTEXITCODE -ne 0) {
                # Kembalikan file asli agar sshd tidak rusak
                [System.IO.File]::WriteAllText($script:SshConfigFile, $originalContent, (New-Object System.Text.UTF8Encoding($false)))
                Write-SshLog "Validasi sshd_config GAGAL (dibatalkan & dikembalikan ke konfigurasi sebelumnya): $($testOut -join ' ')" "ERROR" $LogCallback
                return $false
            }
        }

        Restart-Service -Name "sshd" -Force -ErrorAction Stop
        Write-SshLog "Konfigurasi sshd_config tervalidasi & layanan sshd berjalan (Port=$port, AllowUsers=$($normalizedUsers -join ', '), PasswordAuth=$pwValue)." "OK" $LogCallback

        # 6. Hardening Windows Firewall untuk SSH (Port TCP 22)
        # Nonaktifkan rule bawaan OpenSSH-Server-In-TCP yang mengizinkan akses dari Any
        $builtinRule = Get-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue
        if ($null -ne $builtinRule) {
            Disable-NetFirewallRule -Name "OpenSSH-Server-In-TCP" -ErrorAction SilentlyContinue
            Write-SshLog "Aturan Firewall bawaan 'OpenSSH-Server-In-TCP' (terbuka ke Any) dinonaktifkan." "INFO" $LogCallback
        }

        # Hapus aturan SSH lama milik toolkit agar idempoten
        Get-NetFirewallRule -Group $script:SshFirewallGroup -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -like "$script:SshFirewallPrefix*" } |
            Remove-NetFirewallRule -ErrorAction SilentlyContinue

        New-NetFirewallRule -DisplayName ("{0} (TCP {1})" -f $script:SshFirewallPrefix, $port) `
            -Group $script:SshFirewallGroup `
            -Direction Inbound `
            -Protocol TCP `
            -LocalPort $port `
            -RemoteAddress $allowedSources `
            -Action Allow `
            -Profile Any `
            -ErrorAction Stop | Out-Null

        Write-SshLog "Aturan Firewall SSH diterapkan: TCP $port hanya diizinkan dari [$($allowedSources -join ', ')]." "OK" $LogCallback

        # Tampilkan alamat IP lokal untuk memudahkan uji coba ssh dari Linux/Ubuntu
        $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -ne "127.0.0.1" -and $_.IPAddress -notlike "169.254.*" } |
            Select-Object -ExpandProperty IPAddress)
        if ($ips.Count -gt 0 -and $normalizedUsers.Count -gt 0) {
            $sampleUser = $normalizedUsers[0].Trim('"')
            Write-SshLog "Siap diremote! Contoh dari Linux/Ubuntu: ssh $sampleUser@$($ips[0])" "INFO" $LogCallback
        }

        return $true
    } catch {
        Write-SshLog "Gagal menerapkan OpenSSH Server: $($_.Exception.Message)" "ERROR" $LogCallback
        return $false
    }
}

# ==============================================================================
# FUNGSI ROLLBACK / NONAKTIFKAN KEBIJAKAN OPENSSH SERVER
# ==============================================================================
function Disable-SshServerPolicy {
    <#
    .SYNOPSIS
        Mengembalikan konfigurasi sshd_config, menghapus aturan Firewall SSH toolkit,
        dan menonaktifkan layanan sshd (tanpa meng-uninstall fitur Windows).
    #>
    param(
        [Parameter(Mandatory = $false)]
        [switch]$DryRun,

        [Parameter(Mandatory = $false)]
        [scriptblock]$LogCallback = $null
    )

    if (-not $DryRun -and -not (Test-SshIsAdmin)) {
        Write-SshLog "Gagal: Diperlukan hak akses Administrator untuk menonaktifkan OpenSSH Server." "ERROR" $LogCallback
        return $false
    }

    try {
        if ($DryRun) {
            Write-SshLog "[SIMULASI] Hapus blok terkelola di $script:SshConfigFile, hentikan layanan sshd (Manual), dan hapus aturan Firewall SSH toolkit." "SIMULASI" $LogCallback
            return $true
        }

        # 1. Bersihkan blok terkelola dari sshd_config
        if (Test-Path $script:SshConfigFile) {
            $raw = Get-Content -Path $script:SshConfigFile -Raw -Encoding UTF8
            if ($null -ne $raw -and $raw -match [regex]::Escape($script:SshMarkerBegin)) {
                $cleaned = Remove-ManagedSshConfigBlock -Content $raw
                [System.IO.File]::WriteAllText($script:SshConfigFile, $cleaned, (New-Object System.Text.UTF8Encoding($false)))
                Write-SshLog "Blok konfigurasi toolkit dihapus dari $script:SshConfigFile." "OK" $LogCallback
            }
        }

        # 2. Hapus DefaultShell jika ada
        if (Test-Path $script:SshRegKey) {
            Remove-ItemProperty -Path $script:SshRegKey -Name "DefaultShell" -ErrorAction SilentlyContinue
        }

        # 3. Hapus aturan Firewall SSH milik toolkit
        Get-NetFirewallRule -Group $script:SshFirewallGroup -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -like "$script:SshFirewallPrefix*" } |
            Remove-NetFirewallRule -ErrorAction SilentlyContinue

        # 4. Hentikan layanan sshd & kembalikan StartupType ke Manual
        $svc = Get-Service -Name "sshd" -ErrorAction SilentlyContinue
        if ($null -ne $svc) {
            if ($svc.Status -eq "Running") {
                Stop-Service -Name "sshd" -Force -ErrorAction SilentlyContinue
            }
            Set-Service -Name "sshd" -StartupType Manual -ErrorAction SilentlyContinue
            Write-SshLog "Layanan OpenSSH Server (sshd) dihentikan dan diatur ke Manual." "OK" $LogCallback
        } else {
            Write-SshLog "Layanan OpenSSH Server tidak ditemukan (sudah nonaktif)." "INFO" $LogCallback
        }

        return $true
    } catch {
        Write-SshLog "Gagal melakukan rollback OpenSSH Server: $($_.Exception.Message)" "ERROR" $LogCallback
        return $false
    }
}

# ==============================================================================
# EKSEKUSI LANGSUNG JIKA DIJALANKAN SEBAGAI SKRIP MANDIRI (BUKAN DOT-SOURCED)
# ==============================================================================
if ($MyInvocation.InvocationName -ne '.') {
    if ($Action -eq "Status") {
        $st = Get-SshServerStatus
        Write-SshLog "Status OpenSSH Server: $($st.Label) | Installed=$($st.IsInstalled) | Service=$($st.ServiceStatus) ($($st.StartType)) | FirewallRule=$($st.HasFwRule)" "INFO"
    } elseif ($Action -eq "Disable") {
        $ok = Disable-SshServerPolicy -DryRun:$DryRun
        if (-not $ok) { exit 1 }
    } elseif ($Action -eq "Apply") {
        if ($ConfigPath -eq "") {
            $parentDir = Split-Path -Parent $PSScriptRoot
            $ConfigPath = Join-Path $parentDir "config.json"
        }
        if (-not (Test-Path $ConfigPath)) {
            Write-SshLog "File konfigurasi tidak ditemukan: $ConfigPath" "ERROR"
            exit 1
        }
        $rawJson = Get-Content -Path $ConfigPath -Raw -Encoding UTF8
        $cfg = $rawJson | ConvertFrom-Json
        $localCfgPath = Join-Path (Split-Path -Parent $ConfigPath) "config.local.json"
        if (Test-Path $localCfgPath) {
            $localRaw = Get-Content -Path $localCfgPath -Raw -Encoding UTF8
            if (-not [string]::IsNullOrWhiteSpace($localRaw)) {
                $localObj = $localRaw | ConvertFrom-Json
                if ($null -ne $localObj.openssh_server) {
                    foreach ($p in $localObj.openssh_server.PSObject.Properties) {
                        $cfg.openssh_server | Add-Member -MemberType NoteProperty -Name $p.Name -Value $p.Value -Force
                    }
                }
                if ($null -ne $localObj.admin_account) {
                    foreach ($p in $localObj.admin_account.PSObject.Properties) {
                        $cfg.admin_account | Add-Member -MemberType NoteProperty -Name $p.Name -Value $p.Value -Force
                    }
                }
            }
        }
        if ($null -eq $cfg.openssh_server) {
            Write-SshLog "Bagian 'openssh_server' tidak ditemukan di $ConfigPath" "ERROR"
            exit 1
        }
        $fallbackAdm = "ITAdmin"
        if ($null -ne $cfg.admin_account -and $null -ne $cfg.admin_account.username) {
            $fallbackAdm = $cfg.admin_account.username
        }
        $ok = Set-SshServerPolicy -SshConfig $cfg.openssh_server -FallbackAdminUser $fallbackAdm -DryRun:$DryRun
        if (-not $ok) { exit 1 }
    }
}
