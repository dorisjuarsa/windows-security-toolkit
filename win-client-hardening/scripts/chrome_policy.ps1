<#
.SYNOPSIS
    Modul Kebijakan Google Chrome (Registry Policy) untuk Windows 10/11 (Pro & Home).
.DESCRIPTION
    Mengelola kebijakan resmi Google Chrome melalui Registry HKLM:\SOFTWARE\Policies\Google\Chrome.
    Keunggulan metode Registry Policy ini adalah berjalan penuh di Windows 10/11 Home MAUPUN Pro
    tanpa membutuhkan Group Policy Editor (gpedit.msc).

    Fitur yang diatur berdasarkan config.json:
      - Mode akses URL: blacklist_specific (blokir situs berisiko) atau whitelist_only (blokir semua kecuali whitelist)
      - URLAllowlist (Accurate Online, AnyDesk, Office/Microsoft, Pajak, Intranet, dll.)
      - URLBlocklist (media sosial, file-sharing berisiko, skema javascript://, dll.)
      - ExtensionInstallBlocklist ("*" secara default) & ExtensionInstallAllowlist
      - Safe Browsing, Download Restrictions, Incognito, Guest Mode, DevTools, Password Manager
.EXAMPLE
    .\chrome_policy.ps1 -Action Apply
    .\chrome_policy.ps1 -Action Revert
    .\chrome_policy.ps1 -Action Status
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("Apply", "Revert", "Status")]
    [string]$Action = "Status",

    [Parameter(Mandatory = $false)]
    [string]$ConfigPath = "",

    [Parameter(Mandatory = $false)]
    [ValidateSet("Merge", "Replace")]
    [string]$ApplyMode = "Merge",

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

# ==============================================================================
# KONSTANTA REGISTRY CHROME & MICROSOFT EDGE POLICY
# ==============================================================================
$script:ChromePolicyRoot = "HKLM:\SOFTWARE\Policies\Google\Chrome"
$script:EdgePolicyRoot   = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"

# ==============================================================================
# FUNGSI BANTU LOGGING INTERNAL
# ==============================================================================
function Write-ChromeLog {
    param(
        [string]$Message,
        [ValidateSet("INFO", "OK", "WARN", "ERROR", "SIMULASI")]
        [string]$Level = "INFO",
        [scriptblock]$LogCallback = $null
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $lvlTag    = $Level.PadRight(8)
    $line      = "[$timestamp] [$lvlTag] [CHROME] $Message"

    if ($null -ne $LogCallback) {
        & $LogCallback "[CHROME] $Message" $Level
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
function Test-ChromeIsAdmin {
    try {
        $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

# ==============================================================================
# FUNGSI BANTU MENULIS DAFTAR STRING BERNOMOR (1, 2, 3, ...) KE REGISTRY
# ==============================================================================
function Set-ChromeRegistryStringList {
    param(
        [string]$RootPath = "",
        [string]$SubKeyName,
        [array]$Items,
        [switch]$DryRun,
        [scriptblock]$LogCallback = $null
    )

    if ($RootPath -eq "") { $RootPath = $script:ChromePolicyRoot }
    $targetPath = Join-Path $RootPath $SubKeyName

    if ($DryRun) {
        $count = 0
        if ($null -ne $Items) { $count = $Items.Count }
        Write-ChromeLog "[SIMULASI] Tulis $count entri ke $targetPath" "SIMULASI" $LogCallback
        return
    }

    # Hapus subkey lama agar entri sisa yang sudah dihapus dari config.json tidak tertinggal
    if (Test-Path $targetPath) {
        Remove-Item -Path $targetPath -Recurse -Force -ErrorAction SilentlyContinue
    }

    if ($null -eq $Items -or $Items.Count -eq 0) {
        return
    }

    New-Item -Path $targetPath -Force | Out-Null

    $index = 1
    foreach ($item in $Items) {
        $trimmed = ""
        if ($null -ne $item) {
            $trimmed = $item.ToString().Trim()
        }
        if ($trimmed -ne "") {
            New-ItemProperty -Path $targetPath -Name ([string]$index) -Value $trimmed -PropertyType String -Force | Out-Null
            $index++
        }
    }
}

# ==============================================================================
# FUNGSI CEK STATUS KEBIJAKAN CHROME SAAT INI
# ==============================================================================
function Get-ChromePolicyStatus {
    <#
    .SYNOPSIS
        Memeriksa apakah kebijakan Google Chrome sedang aktif di Registry.
    #>
    $isConfigured   = $false
    $modeDetected   = "Tidak Dikonfigurasi"
    $blockCount     = 0
    $allowCount     = 0
    $extBlockedAll  = $false

    if (Test-Path $script:ChromePolicyRoot) {
        $blockPath = Join-Path $script:ChromePolicyRoot "URLBlocklist"
        $allowPath = Join-Path $script:ChromePolicyRoot "URLAllowlist"
        $extPath   = Join-Path $script:ChromePolicyRoot "ExtensionInstallBlocklist"

        if (Test-Path $blockPath) {
            $key = Get-Item -Path $blockPath -ErrorAction SilentlyContinue
            if ($null -ne $key) {
                $names = $key.GetValueNames()
                $blockCount = $names.Count
                foreach ($n in $names) {
                    if ($key.GetValue($n) -eq "*") {
                        $modeDetected = "Whitelist Ketat (Hanya URL Terdaftar)"
                    }
                }
                if ($blockCount -gt 0 -and $modeDetected -eq "Tidak Dikonfigurasi") {
                    $modeDetected = "Blacklist Situs Berisiko"
                }
                if ($blockCount -gt 0) { $isConfigured = $true }
            }
        }

        if (Test-Path $allowPath) {
            $keyAllow = Get-Item -Path $allowPath -ErrorAction SilentlyContinue
            if ($null -ne $keyAllow) {
                $allowCount = $keyAllow.GetValueNames().Count
                if ($allowCount -gt 0) { $isConfigured = $true }
            }
        }

        if (Test-Path $extPath) {
            $keyExt = Get-Item -Path $extPath -ErrorAction SilentlyContinue
            if ($null -ne $keyExt) {
                foreach ($n in $keyExt.GetValueNames()) {
                    if ($keyExt.GetValue($n) -eq "*") {
                        $extBlockedAll = $true
                        $isConfigured = $true
                    }
                }
            }
        }

        $rootProps = Get-Item -Path $script:ChromePolicyRoot -ErrorAction SilentlyContinue
        if ($null -ne $rootProps -and $rootProps.GetValueNames().Count -gt 0) {
            $isConfigured = $true
            if ($modeDetected -eq "Tidak Dikonfigurasi") {
                $modeDetected = "Aktif (Hardening Dasar)"
            }
        }
    }

    $edgeConfigured = (Test-Path $script:EdgePolicyRoot)

    return New-Object PSObject -Property @{
        IsConfigured     = $isConfigured
        EdgeConfigured   = $edgeConfigured
        ModeLabel        = $modeDetected
        BlocklistCount   = $blockCount
        AllowlistCount   = $allowCount
        ExtensionsLocked = $extBlockedAll
    }
}

# ==============================================================================
# FUNGSI BANTU BACA & GABUNG (MERGE) DAFTAR STRING REGISTRY TANPA DUPLIKAT
# ==============================================================================
function Get-ChromeRegistryStringList {
    param([string]$SubKeyName)
    $targetPath = Join-Path $script:ChromePolicyRoot $SubKeyName
    $items = @()
    if (-not (Test-Path $targetPath)) { return $items }
    try {
        $key = Get-Item -Path $targetPath -ErrorAction Stop
        foreach ($n in $key.GetValueNames()) {
            $v = $key.GetValue($n)
            if ($null -ne $v -and $v.ToString().Trim() -ne "") {
                $items += $v.ToString().Trim()
            }
        }
    } catch {}
    return $items
}

function Merge-UniqueStringLists {
    param(
        [array]$Existing,
        [array]$Incoming
    )
    $merged = @()
    $seen = @{}
    foreach ($arr in @($Existing, $Incoming)) {
        if ($null -eq $arr) { continue }
        foreach ($item in $arr) {
            if ($null -eq $item) { continue }
            $val = $item.ToString().Trim()
            if ($val -eq "") { continue }
            $lower = $val.ToLower()
            if (-not $seen.ContainsKey($lower)) {
                $seen[$lower] = $true
                $merged += $val
            }
        }
    }
    return $merged
}

# ==============================================================================
# FUNGSI TERAPKAN KEBIJAKAN GOOGLE CHROME (MENDUKUNG MERGE & REPLACE)
# ==============================================================================
function Set-ChromePolicy {
    <#
    .SYNOPSIS
        Menerapkan kebijakan keamanan Google Chrome dari objek konfigurasi chrome_policy.
        Mendukung ApplyMode = 'Merge' (gabung dengan aturan PC saat ini) atau 'Replace' (timpa penuh).
    #>
    param(
        [Parameter(Mandatory = $true)]
        [PSObject]$ChromeConfig,

        [Parameter(Mandatory = $false)]
        [ValidateSet("Merge", "Replace")]
        [string]$ApplyMode = "Merge",

        [Parameter(Mandatory = $false)]
        [switch]$DryRun,

        [Parameter(Mandatory = $false)]
        [scriptblock]$LogCallback = $null
    )

    if (-not $DryRun -and -not (Test-ChromeIsAdmin)) {
        Write-ChromeLog "Gagal: Diperlukan hak akses Administrator untuk menerapkan kebijakan Chrome." "ERROR" $LogCallback
        return $false
    }

    try {
        Write-ChromeLog "Menerapkan kebijakan Google Chrome ke $script:ChromePolicyRoot (Mode Simpan: $ApplyMode)..." "INFO" $LogCallback

        if (-not $DryRun) {
            if (-not (Test-Path $script:ChromePolicyRoot)) {
                New-Item -Path $script:ChromePolicyRoot -Force | Out-Null
            }
        } else {
            Write-ChromeLog "[SIMULASI] Pastikan key $script:ChromePolicyRoot tersedia." "SIMULASI" $LogCallback
        }

        # 1. Tentukan daftar blokir & izin URL berdasarkan mode (default v2.1: whitelist_only)
        $mode = "whitelist_only"
        if ($null -ne $ChromeConfig.mode -and $ChromeConfig.mode -ne "") {
            $mode = $ChromeConfig.mode.ToString().Trim().ToLower()
        }

        $incomingAllow = @()
        if ($null -ne $ChromeConfig.url_allowlist) { $incomingAllow = @($ChromeConfig.url_allowlist) }

        $incomingBlock = @()
        if ($null -ne $ChromeConfig.url_blocklist) { $incomingBlock = @($ChromeConfig.url_blocklist) }

        if ($ApplyMode -eq "Merge") {
            $existingAllow = Get-ChromeRegistryStringList -SubKeyName "URLAllowlist"
            $allowList = Merge-UniqueStringLists -Existing $existingAllow -Incoming $incomingAllow
        } else {
            $allowList = Merge-UniqueStringLists -Existing @() -Incoming $incomingAllow
        }

        if ($mode -eq "whitelist_only") {
            Write-ChromeLog "Mode Chrome: WHITELIST KETAT (semua URL '*' diblokir kecuali url_allowlist)." "INFO" $LogCallback
            $blockList = @("*")
        } else {
            Write-ChromeLog "Mode Chrome: BLACKLIST RISIKO (hanya URL di url_blocklist yang diblokir)." "INFO" $LogCallback
            if ($ApplyMode -eq "Merge") {
                $existingBlock = @(Get-ChromeRegistryStringList -SubKeyName "URLBlocklist" | Where-Object { $_ -ne "*" })
                $blockList = Merge-UniqueStringLists -Existing $existingBlock -Incoming $incomingBlock
            } else {
                $blockList = Merge-UniqueStringLists -Existing @() -Incoming $incomingBlock
            }
        }

        Set-ChromeRegistryStringList -SubKeyName "URLBlocklist" -Items $blockList -DryRun:$DryRun -LogCallback $LogCallback
        Set-ChromeRegistryStringList -SubKeyName "URLAllowlist" -Items $allowList -DryRun:$DryRun -LogCallback $LogCallback

        # 2. Kebijakan Ekstensi Chrome (mencegah ekstensi adware/pencuri sesi)
        $extBlockList = @()
        if ($ChromeConfig.block_all_extensions_by_default -eq $true) {
            $extBlockList = @("*")
            Write-ChromeLog "Ekstensi Chrome: Semua ekstensi diblokir secara default (*)." "INFO" $LogCallback
        }
        Set-ChromeRegistryStringList -SubKeyName "ExtensionInstallBlocklist" -Items $extBlockList -DryRun:$DryRun -LogCallback $LogCallback

        $incomingExtAllow = @()
        if ($null -ne $ChromeConfig.extension_allowlist) { $incomingExtAllow = @($ChromeConfig.extension_allowlist) }
        if ($ApplyMode -eq "Merge") {
            $existingExtAllow = Get-ChromeRegistryStringList -SubKeyName "ExtensionInstallAllowlist"
            $extAllowList = Merge-UniqueStringLists -Existing $existingExtAllow -Incoming $incomingExtAllow
        } else {
            $extAllowList = Merge-UniqueStringLists -Existing @() -Incoming $incomingExtAllow
        }
        Set-ChromeRegistryStringList -SubKeyName "ExtensionInstallAllowlist" -Items $extAllowList -DryRun:$DryRun -LogCallback $LogCallback

        # 3. Pengaturan keamanan browser tambahan (DWORD Policies)
        $dwordPolicies = @{}

        # Safe Browsing: 0=Off, 1=Standard, 2=Enhanced
        if ($null -ne $ChromeConfig.safe_browsing_protection_level) {
            $dwordPolicies["SafeBrowsingProtectionLevel"] = [int]$ChromeConfig.safe_browsing_protection_level
        }

        # DownloadRestrictions: 0=No restriction, 1=Block dangerous, 2=Block potentially dangerous/malicious, 3=Block all
        if ($null -ne $ChromeConfig.download_restrictions) {
            $dwordPolicies["DownloadRestrictions"] = [int]$ChromeConfig.download_restrictions
        }

        # IncognitoModeAvailability: 0=Enabled, 1=Disabled, 2=Forced
        if ($ChromeConfig.disable_incognito -eq $true) {
            $dwordPolicies["IncognitoModeAvailability"] = 1
        } else {
            $dwordPolicies["IncognitoModeAvailability"] = 0
        }

        # BrowserGuestModeEnabled: 0=Disabled, 1=Enabled
        if ($ChromeConfig.disable_guest_mode -eq $true) {
            $dwordPolicies["BrowserGuestModeEnabled"] = 0
        } else {
            $dwordPolicies["BrowserGuestModeEnabled"] = 1
        }

        # DeveloperToolsAvailability: 1=Allow, 2=Disallow
        if ($ChromeConfig.disable_developer_tools -eq $true) {
            $dwordPolicies["DeveloperToolsAvailability"] = 2
        } else {
            $dwordPolicies["DeveloperToolsAvailability"] = 1
        }

        # PasswordManagerEnabled: 0=Disabled, 1=Enabled
        if ($ChromeConfig.disable_password_manager -eq $true) {
            $dwordPolicies["PasswordManagerEnabled"] = 0
        } else {
            $dwordPolicies["PasswordManagerEnabled"] = 1
        }

        foreach ($policyName in $dwordPolicies.Keys) {
            $val = $dwordPolicies[$policyName]
            if ($DryRun) {
                Write-ChromeLog "[SIMULASI] Set Chrome Policy $policyName = $val" "SIMULASI" $LogCallback
            } else {
                Set-ItemProperty -Path $script:ChromePolicyRoot -Name $policyName -Value $val -Type DWord -Force
            }
        }

        Write-ChromeLog "Kebijakan Google Chrome BERHASIL diterapkan (URLBlocklist=$($blockList.Count), URLAllowlist=$($allowList.Count), ExtAllow=$($extAllowList.Count))." "OK" $LogCallback

        # 4. Terapkan kebijakan yang sama ke Microsoft Edge agar operator tidak bypass lewat Edge bawaan Windows
        $applyEdge = $true
        if ($null -ne $ChromeConfig.apply_to_edge_also) {
            $applyEdge = [bool]$ChromeConfig.apply_to_edge_also
        }
        if ($applyEdge) {
            Write-ChromeLog "Menyelaraskan kebijakan yang sama ke Microsoft Edge ($script:EdgePolicyRoot)..." "INFO" $LogCallback
            if (-not $DryRun) {
                if (-not (Test-Path $script:EdgePolicyRoot)) {
                    New-Item -Path $script:EdgePolicyRoot -Force | Out-Null
                }
            } else {
                Write-ChromeLog "[SIMULASI] Pastikan key $script:EdgePolicyRoot tersedia." "SIMULASI" $LogCallback
            }

            Set-ChromeRegistryStringList -RootPath $script:EdgePolicyRoot -SubKeyName "URLBlocklist" -Items $blockList -DryRun:$DryRun -LogCallback $LogCallback
            Set-ChromeRegistryStringList -RootPath $script:EdgePolicyRoot -SubKeyName "URLAllowlist" -Items $allowList -DryRun:$DryRun -LogCallback $LogCallback
            Set-ChromeRegistryStringList -RootPath $script:EdgePolicyRoot -SubKeyName "ExtensionInstallBlocklist" -Items $extBlockList -DryRun:$DryRun -LogCallback $LogCallback
            Set-ChromeRegistryStringList -RootPath $script:EdgePolicyRoot -SubKeyName "ExtensionInstallAllowlist" -Items $extAllowList -DryRun:$DryRun -LogCallback $LogCallback

            $edgeDwords = @{
                "SmartScreenEnabled"         = 1
                "DownloadRestrictions"       = if ($null -ne $ChromeConfig.download_restrictions) { [int]$ChromeConfig.download_restrictions } else { 2 }
                "InPrivateModeAvailability"  = if ($ChromeConfig.disable_incognito -eq $true) { 1 } else { 0 }
                "BrowserGuestModeEnabled"    = if ($ChromeConfig.disable_guest_mode -eq $true) { 0 } else { 1 }
                "DeveloperToolsAvailability" = if ($ChromeConfig.disable_developer_tools -eq $true) { 2 } else { 1 }
                "PasswordManagerEnabled"     = if ($ChromeConfig.disable_password_manager -eq $true) { 0 } else { 1 }
            }
            foreach ($ep in $edgeDwords.Keys) {
                $ev = $edgeDwords[$ep]
                if ($DryRun) {
                    Write-ChromeLog "[SIMULASI] Set Edge Policy $ep = $ev" "SIMULASI" $LogCallback
                } else {
                    Set-ItemProperty -Path $script:EdgePolicyRoot -Name $ep -Value $ev -Type DWord -Force
                }
            }
            Write-ChromeLog "Kebijakan Microsoft Edge BERHASIL diselaraskan (cek via 'edge://policy')." "OK" $LogCallback
        }

        Write-ChromeLog "Tips: Buka 'chrome://policy' & 'edge://policy' lalu klik 'Reload policies' untuk memverifikasi." "INFO" $LogCallback
        return $true
    } catch {
        Write-ChromeLog "Gagal menerapkan kebijakan Google Chrome: $($_.Exception.Message)" "ERROR" $LogCallback
        return $false
    }
}

# ==============================================================================
# FUNGSI HAPUS / KEMBALIKAN KEBIJAKAN GOOGLE CHROME KE DEFAULT
# ==============================================================================
function Reset-ChromePolicy {
    <#
    .SYNOPSIS
        Menghapus seluruh kebijakan Google Chrome di HKLM:\SOFTWARE\Policies\Google\Chrome.
    #>
    param(
        [Parameter(Mandatory = $false)]
        [switch]$DryRun,

        [Parameter(Mandatory = $false)]
        [scriptblock]$LogCallback = $null
    )

    if (-not $DryRun -and -not (Test-ChromeIsAdmin)) {
        Write-ChromeLog "Gagal: Diperlukan hak akses Administrator untuk mereset kebijakan Chrome." "ERROR" $LogCallback
        return $false
    }

    try {
        $hasChrome = Test-Path $script:ChromePolicyRoot
        $hasEdge   = Test-Path $script:EdgePolicyRoot

        if (-not $hasChrome -and -not $hasEdge) {
            Write-ChromeLog "Tidak ditemukan kebijakan Google Chrome maupun Microsoft Edge di Registry (sudah bersih)." "INFO" $LogCallback
            return $true
        }

        if ($DryRun) {
            if ($hasChrome) { Write-ChromeLog "[SIMULASI] Hapus seluruh key $script:ChromePolicyRoot" "SIMULASI" $LogCallback }
            if ($hasEdge)   { Write-ChromeLog "[SIMULASI] Hapus seluruh key $script:EdgePolicyRoot" "SIMULASI" $LogCallback }
            return $true
        }

        if ($hasChrome) { Remove-Item -Path $script:ChromePolicyRoot -Recurse -Force }
        if ($hasEdge)   { Remove-Item -Path $script:EdgePolicyRoot   -Recurse -Force }
        Write-ChromeLog "Kebijakan Google Chrome & Microsoft Edge BERHASIL dikembalikan ke default (dihapus dari Registry)." "OK" $LogCallback
        return $true
    } catch {
        Write-ChromeLog "Gagal mereset kebijakan Google Chrome: $($_.Exception.Message)" "ERROR" $LogCallback
        return $false
    }
}

# ==============================================================================
# EKSEKUSI LANGSUNG JIKA DIJALANKAN SEBAGAI SKRIP MANDIRI (BUKAN DOT-SOURCED)
# ==============================================================================
if ($MyInvocation.InvocationName -ne '.') {
    if ($Action -eq "Status") {
        $st = Get-ChromePolicyStatus
        Write-ChromeLog "Status Chrome Policy: Aktif=$($st.IsConfigured) | Mode=$($st.ModeLabel) | Blocklist=$($st.BlocklistCount) | Allowlist=$($st.AllowlistCount) | EkstensiTerkunci=$($st.ExtensionsLocked)" "INFO"
    } elseif ($Action -eq "Revert") {
        $ok = Reset-ChromePolicy -DryRun:$DryRun
        if (-not $ok) { exit 1 }
    } elseif ($Action -eq "Apply") {
        if ($ConfigPath -eq "") {
            $parentDir = Split-Path -Parent $PSScriptRoot
            $ConfigPath = Join-Path $parentDir "config.json"
        }
        if (-not (Test-Path $ConfigPath)) {
            Write-ChromeLog "File konfigurasi tidak ditemukan: $ConfigPath" "ERROR"
            exit 1
        }
        $rawJson = Get-Content -Path $ConfigPath -Raw -Encoding UTF8
        $cfg = $rawJson | ConvertFrom-Json
        $localCfgPath = Join-Path (Split-Path -Parent $ConfigPath) "config.local.json"
        if (Test-Path $localCfgPath) {
            $localRaw = Get-Content -Path $localCfgPath -Raw -Encoding UTF8
            if (-not [string]::IsNullOrWhiteSpace($localRaw)) {
                $localObj = $localRaw | ConvertFrom-Json
                if ($null -ne $localObj.chrome_policy) {
                    foreach ($p in $localObj.chrome_policy.PSObject.Properties) {
                        $cfg.chrome_policy | Add-Member -MemberType NoteProperty -Name $p.Name -Value $p.Value -Force
                    }
                }
            }
        }
        if ($null -eq $cfg.chrome_policy) {
            Write-ChromeLog "Bagian 'chrome_policy' tidak ditemukan di $ConfigPath" "ERROR"
            exit 1
        }
        $ok = Set-ChromePolicy -ChromeConfig $cfg.chrome_policy -ApplyMode $ApplyMode -DryRun:$DryRun
        if (-not $ok) { exit 1 }
    }
}
