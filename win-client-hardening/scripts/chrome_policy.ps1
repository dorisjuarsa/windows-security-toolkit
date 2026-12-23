<#
.SYNOPSIS
    Modul Kebijakan Google Chrome & Microsoft Edge (Registry Policy) untuk Windows 10/11 (Pro & Home).
.DESCRIPTION
    Mengelola kebijakan resmi Google Chrome & Microsoft Edge melalui Registry Policy.
    Keunggulan metode Registry Policy ini adalah berjalan penuh di Windows 10/11 Home MAUPUN Pro
    tanpa membutuhkan Group Policy Editor (gpedit.msc).

    Arsitektur v2.2.3 (Per-Role Operator-Only):
      - Secara default (apply_to_operators_only = true), kebijakan ketat Whitelist-Only diterapkan
        KHUSUS ke hive profil seluruh akun lokal ber-Role Operator
        (HKEY_USERS\<OperatorSID>\Software\Policies\Google\Chrome & Microsoft\Edge).
      - Kebijakan global HKLM:\SOFTWARE\Policies\Google\Chrome & Microsoft\Edge serta hive akun
        ber-Role Service dibersihkan otomatis sehingga akun Service (IT) 100% BEBAS browsing semua situs!
      - Jika migrasi dari versi lama (HKLM -> Operator) dalam mode Merge, daftar URLAllowlist
        yang sudah ada di HKLM otomatis dibawa ke profil Operator agar tidak ada domain kantor yang hilang.

    Fitur yang diatur berdasarkan config.json:
      - Mode akses URL: whitelist_only (default: blokir semua '*' kecuali URLAllowlist) atau blacklist_specific
      - URLAllowlist (Accurate, AnyDesk, Office, Pajak, Intranet, file://*, blob:*, data:*, about:blank, print)
      - ExtensionInstallBlocklist ("*" secara default) & ExtensionInstallAllowlist
      - Safe Browsing, Download Restrictions, Incognito/InPrivate, Guest Mode, DevTools, Password Manager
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
$script:ChromePolicyRoot    = "HKLM:\SOFTWARE\Policies\Google\Chrome"
$script:EdgePolicyRoot      = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
$script:ChromePolicyRelPath = "Software\Policies\Google\Chrome"
$script:EdgePolicyRelPath   = "Software\Policies\Microsoft\Edge"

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
# FUNGSI CEK ADMINISTRATOR & RESOLUSI USER BERBASIS ROLE (SELF-CONTAINED)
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

function Get-ChromeAdminGroupName {
    try {
        $sidObj = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
        $ntAcc  = $sidObj.Translate([System.Security.Principal.NTAccount])
        return ($ntAcc.Value -split "\\")[-1]
    } catch {
        return "Administrators"
    }
}

function Get-ChromeLocalUsersByRole {
    param(
        [ValidateSet("Operator", "Service", "AllNonBuiltIn")]
        [string]$RoleFilter = "Operator"
    )

    $adminGroup   = Get-ChromeAdminGroupName
    $adminMembers = @()
    try {
        $adminMembers = @(Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop | ForEach-Object { $_.Name })
    } catch {}

    $results = @()
    $allUsers = Get-LocalUser -ErrorAction SilentlyContinue
    foreach ($u in $allUsers) {
        if ($null -eq $u -or $null -eq $u.SID) { continue }
        $sidStr = $u.SID.Value
        $isBuiltIn = ($sidStr -match "-(500|501|503|504)$" -or $u.Name -in @("Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount"))
        if ($isBuiltIn) { continue }

        $isAdm = $false
        foreach ($am in $adminMembers) {
            if ($am -match "(^|\\)$([regex]::Escape($u.Name))$") { $isAdm = $true; break }
        }

        if ($RoleFilter -eq "Operator" -and $isAdm) { continue }
        if ($RoleFilter -eq "Service"  -and -not $isAdm) { continue }

        $results += New-Object PSObject -Property @{
            Name    = $u.Name
            SID     = $sidStr
            IsAdmin = $isAdm
            Enabled = [bool]$u.Enabled
        }
    }
    return $results
}

function Ensure-ChromeUserProfilePath {
    param(
        [string]$UserSid,
        [string]$Username,
        [switch]$CreateIfMissing
    )

    $profListKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$UserSid"
    if (Test-Path $profListKey) {
        $pPath = (Get-ItemProperty -Path $profListKey -Name "ProfileImagePath" -ErrorAction SilentlyContinue).ProfileImagePath
        if (-not [string]::IsNullOrWhiteSpace($pPath) -and (Test-Path (Join-Path $pPath "NTUSER.DAT"))) {
            return $pPath
        }
    }

    if (-not $CreateIfMissing) {
        return ""
    }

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
        try { Add-Type -TypeDefinition $pinvoke -ErrorAction SilentlyContinue } catch {}
    }

    if ("WchUserEnvNative" -as [type]) {
        try {
            $sb = New-Object System.Text.StringBuilder 260
            $hr = [WchUserEnvNative]::CreateProfile($UserSid, $Username, $sb, 260)
            if ($hr -eq 0 -or $hr -eq -2147024713) {
                $createdPath = $sb.ToString()
                if (-not [string]::IsNullOrWhiteSpace($createdPath) -and (Test-Path (Join-Path $createdPath "NTUSER.DAT"))) {
                    return $createdPath
                }
                if (Test-Path $profListKey) {
                    $pPath2 = (Get-ItemProperty -Path $profListKey -Name "ProfileImagePath" -ErrorAction SilentlyContinue).ProfileImagePath
                    if (-not [string]::IsNullOrWhiteSpace($pPath2) -and (Test-Path (Join-Path $pPath2 "NTUSER.DAT"))) {
                        return $pPath2
                    }
                }
            }
        } catch {}
    }

    return ""
}

function Invoke-WithChromeUserHive {
    param(
        [Parameter(Mandatory = $true)][string]$UserSid,
        [Parameter(Mandatory = $true)][string]$Username,
        [switch]$CreateProfileIfMissing,
        [Parameter(Mandatory = $true)][scriptblock]$ActionBlock,
        [scriptblock]$LogCallback = $null
    )

    $loadedPath   = "Registry::HKEY_USERS\$UserSid"
    $tempMountKey = "HKU\WCH_ChrOp"
    $mountedTemp  = $false
    $hiveRoot     = ""

    try {
        if (Test-Path $loadedPath) {
            $hiveRoot = $loadedPath
        } else {
            $profDir = Ensure-ChromeUserProfilePath -UserSid $UserSid -Username $Username -CreateIfMissing:$CreateProfileIfMissing
            if ($profDir -eq "") {
                return $null
            }
            $ntu = Join-Path $profDir "NTUSER.DAT"
            if (-not (Test-Path $ntu)) {
                return $null
            }
            $lp = Start-Process -FilePath "reg.exe" -ArgumentList @("load", $tempMountKey, "`"$ntu`"") -Wait -PassThru -WindowStyle Hidden
            if ($lp.ExitCode -eq 0) {
                $mountedTemp = $true
                $hiveRoot = "Registry::HKEY_USERS\WCH_ChrOp"
            } else {
                Write-ChromeLog "Tidak dapat memuat hive NTUSER.DAT milik '$Username' (ExitCode=$($lp.ExitCode))." "WARN" $LogCallback
                return $null
            }
        }

        if ($hiveRoot -ne "") {
            return (& $ActionBlock $hiveRoot)
        }
        return $null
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
                Write-ChromeLog "Peringatan: reg unload hive '$Username' belum selesai bersih (akan dilepas otomatis saat restart)." "WARN" $LogCallback
            }
        }
    }
}

# ==============================================================================
# FUNGSI BANTU BACA, GABUNG (MERGE), & TULIS DAFTAR STRING REGISTRY
# ==============================================================================
function Get-ChromeRegistryStringList {
    param(
        [string]$RootPath = "",
        [string]$SubKeyName
    )
    if ($RootPath -eq "") { $RootPath = $script:ChromePolicyRoot }
    $targetPath = Join-Path $RootPath $SubKeyName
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

    # Hapus subkey lama agar entri sisa yang sudah dihapus dari config tidak tertinggal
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
# FUNGSI BACA DETAIL POLICY DARI SATU ROOT CHROME & EDGE
# ==============================================================================
function Read-ChromePolicyFromRoot {
    param(
        [Parameter(Mandatory = $true)][string]$ChromeRoot,
        [Parameter(Mandatory = $true)][string]$EdgeRoot
    )

    $isConfigured    = $false
    $mode            = "blacklist_specific"
    $modeDetected    = "Tidak Dikonfigurasi"
    $allowList       = @()
    $blockList       = @()
    $extBlockList    = @()
    $extAllowList    = @()
    $extBlockedAll   = $false
    $safeBrowsing    = 2
    $downloads       = 2
    $noIncog         = $false
    $noGuest         = $false
    $noDevTools      = $false
    $noPassMgr       = $false

    if (Test-Path $ChromeRoot) {
        $allowList    = @(Get-ChromeRegistryStringList -RootPath $ChromeRoot -SubKeyName "URLAllowlist")
        $blockList    = @(Get-ChromeRegistryStringList -RootPath $ChromeRoot -SubKeyName "URLBlocklist")
        $extBlockList = @(Get-ChromeRegistryStringList -RootPath $ChromeRoot -SubKeyName "ExtensionInstallBlocklist")
        $extAllowList = @(Get-ChromeRegistryStringList -RootPath $ChromeRoot -SubKeyName "ExtensionInstallAllowlist")

        if ($blockList -contains "*") {
            $mode         = "whitelist_only"
            $modeDetected = "Whitelist Ketat (Hanya URL Terdaftar)"
        } elseif ($blockList.Count -gt 0) {
            $mode         = "blacklist_specific"
            $modeDetected = "Blacklist Situs Berisiko"
        }

        if ($extBlockList -contains "*") {
            $extBlockedAll = $true
            $isConfigured  = $true
        }

        if ($blockList.Count -gt 0 -or $allowList.Count -gt 0 -or $extAllowList.Count -gt 0) {
            $isConfigured = $true
        }

        $rootProps = Get-ItemProperty -Path $ChromeRoot -ErrorAction SilentlyContinue
        if ($null -ne $rootProps) {
            if ($null -ne $rootProps.SafeBrowsingProtectionLevel) { $safeBrowsing = [int]$rootProps.SafeBrowsingProtectionLevel; $isConfigured = $true }
            if ($null -ne $rootProps.DownloadRestrictions)        { $downloads    = [int]$rootProps.DownloadRestrictions; $isConfigured = $true }
            if ($null -ne $rootProps.IncognitoModeAvailability)   { $noIncog      = ([int]$rootProps.IncognitoModeAvailability -eq 1); $isConfigured = $true }
            if ($null -ne $rootProps.BrowserGuestModeEnabled)     { $noGuest      = ([int]$rootProps.BrowserGuestModeEnabled -eq 0); $isConfigured = $true }
            if ($null -ne $rootProps.DeveloperToolsAvailability)  { $noDevTools   = ([int]$rootProps.DeveloperToolsAvailability -eq 2); $isConfigured = $true }
            if ($null -ne $rootProps.PasswordManagerEnabled)      { $noPassMgr    = ([int]$rootProps.PasswordManagerEnabled -eq 0); $isConfigured = $true }
        }

        if ($isConfigured -and $modeDetected -eq "Tidak Dikonfigurasi") {
            $modeDetected = "Aktif (Hardening Dasar)"
        }
    }

    $edgeConfigured = (Test-Path $EdgeRoot)

    return New-Object PSObject -Property @{
        IsConfigured         = $isConfigured
        EdgeConfigured       = $edgeConfigured
        Mode                 = $mode
        ModeLabel            = $modeDetected
        BlocklistCount       = $blockList.Count
        AllowlistCount       = $allowList.Count
        ExtensionsLocked     = $extBlockedAll
        UrlAllowlist         = $allowList
        UrlBlocklist         = $blockList
        ExtensionBlockAll    = $extBlockedAll
        ExtensionAllowlist   = $extAllowList
        SafeBrowsingLevel    = $safeBrowsing
        DownloadRestrictions = $downloads
        DisableIncognito     = $noIncog
        DisableGuestMode     = $noGuest
        DisableDevTools      = $noDevTools
        DisablePasswordMgr   = $noPassMgr
    }
}

# ==============================================================================
# FUNGSI CEK STATUS KEBIJAKAN CHROME & EDGE SAAT INI (PER-ROLE OPERATOR + HKLM)
# ==============================================================================
function Get-ChromePolicyStatus {
    <#
    .SYNOPSIS
        Memeriksa status kebijakan Google Chrome & Edge saat ini.
        Mengecek seluruh hive akun ber-Role Operator (v2.2.3) serta deteksi fallback HKLM lama.
    #>
    $opUsers            = @(Get-ChromeLocalUsersByRole -RoleFilter "Operator")
    $opConfiguredCount  = 0
    $opConfiguredNames  = @()
    $firstOpDetail      = $null

    foreach ($op in $opUsers) {
        $det = Invoke-WithChromeUserHive -UserSid $op.SID -Username $op.Name -CreateProfileIfMissing:$false -ActionBlock {
            param($hiveRoot)
            $cRoot = Join-Path $hiveRoot $script:ChromePolicyRelPath
            $eRoot = Join-Path $hiveRoot $script:EdgePolicyRelPath
            return (Read-ChromePolicyFromRoot -ChromeRoot $cRoot -EdgeRoot $eRoot)
        }
        if ($null -ne $det -and $det.IsConfigured) {
            $opConfiguredCount++
            $opConfiguredNames += $op.Name
            if ($null -eq $firstOpDetail) { $firstOpDetail = $det }
        }
    }

    $hklmDetail = Read-ChromePolicyFromRoot -ChromeRoot $script:ChromePolicyRoot -EdgeRoot $script:EdgePolicyRoot
    $hasLegacyHklm = $hklmDetail.IsConfigured -or $hklmDetail.EdgeConfigured

    if ($null -ne $firstOpDetail) {
        $scope      = if ($hasLegacyHklm) { "MixedLegacy" } else { "OperatorOnly" }
        $scopeLabel = if ($hasLegacyHklm) {
            "Operator ($opConfiguredCount) + HKLM Lama!"
        } else {
            "Khusus Operator ($opConfiguredCount akun)"
        }
        return New-Object PSObject -Property @{
            IsConfigured         = $true
            EdgeConfigured       = $firstOpDetail.EdgeConfigured
            Scope                = $scope
            ScopeLabel           = $scopeLabel
            HasLegacyHklm        = $hasLegacyHklm
            OperatorCount        = $opConfiguredCount
            OperatorNames        = $opConfiguredNames
            Mode                 = $firstOpDetail.Mode
            ModeLabel            = $firstOpDetail.ModeLabel
            BlocklistCount       = $firstOpDetail.BlocklistCount
            AllowlistCount       = $firstOpDetail.AllowlistCount
            ExtensionsLocked     = $firstOpDetail.ExtensionsLocked
            UrlAllowlist         = $firstOpDetail.UrlAllowlist
            UrlBlocklist         = $firstOpDetail.UrlBlocklist
            ExtensionBlockAll    = $firstOpDetail.ExtensionBlockAll
            ExtensionAllowlist   = $firstOpDetail.ExtensionAllowlist
            SafeBrowsingLevel    = $firstOpDetail.SafeBrowsingLevel
            DownloadRestrictions = $firstOpDetail.DownloadRestrictions
            DisableIncognito     = $firstOpDetail.DisableIncognito
            DisableGuestMode     = $firstOpDetail.DisableGuestMode
            DisableDevTools      = $firstOpDetail.DisableDevTools
            DisablePasswordMgr   = $firstOpDetail.DisablePasswordMgr
        }
    }

    if ($hasLegacyHklm) {
        return New-Object PSObject -Property @{
            IsConfigured         = $true
            EdgeConfigured       = $hklmDetail.EdgeConfigured
            Scope                = "GlobalHKLM"
            ScopeLabel           = "Global HKLM (Lama - Service ikut kena)"
            HasLegacyHklm        = $true
            OperatorCount        = 0
            OperatorNames        = @()
            Mode                 = $hklmDetail.Mode
            ModeLabel            = $hklmDetail.ModeLabel
            BlocklistCount       = $hklmDetail.BlocklistCount
            AllowlistCount       = $hklmDetail.AllowlistCount
            ExtensionsLocked     = $hklmDetail.ExtensionsLocked
            UrlAllowlist         = $hklmDetail.UrlAllowlist
            UrlBlocklist         = $hklmDetail.UrlBlocklist
            ExtensionBlockAll    = $hklmDetail.ExtensionBlockAll
            ExtensionAllowlist   = $hklmDetail.ExtensionAllowlist
            SafeBrowsingLevel    = $hklmDetail.SafeBrowsingLevel
            DownloadRestrictions = $hklmDetail.DownloadRestrictions
            DisableIncognito     = $hklmDetail.DisableIncognito
            DisableGuestMode     = $hklmDetail.DisableGuestMode
            DisableDevTools      = $hklmDetail.DisableDevTools
            DisablePasswordMgr   = $hklmDetail.DisablePasswordMgr
        }
    }

    return New-Object PSObject -Property @{
        IsConfigured         = $false
        EdgeConfigured       = $false
        Scope                = "None"
        ScopeLabel           = "Belum Diatur"
        HasLegacyHklm        = $false
        OperatorCount        = 0
        OperatorNames        = @()
        Mode                 = "blacklist_specific"
        ModeLabel            = "Tidak Dikonfigurasi"
        BlocklistCount       = 0
        AllowlistCount       = 0
        ExtensionsLocked     = $false
        UrlAllowlist         = @()
        UrlBlocklist         = @()
        ExtensionBlockAll    = $false
        ExtensionAllowlist   = @()
        SafeBrowsingLevel    = 2
        DownloadRestrictions = 2
        DisableIncognito     = $false
        DisableGuestMode     = $false
        DisableDevTools      = $false
        DisablePasswordMgr   = $false
    }
}

# ==============================================================================
# FUNGSI TULIS POLICY CHROME & EDGE KE TARGET ROOT (HKLM ATAU HIVE USER)
# ==============================================================================
function Write-BrowserPoliciesToRoot {
    param(
        [Parameter(Mandatory = $true)][string]$ChromeRoot,
        [Parameter(Mandatory = $true)][string]$EdgeRoot,
        [Parameter(Mandatory = $true)][PSObject]$ChromeConfig,
        [array]$BlockList,
        [array]$AllowList,
        [array]$ExtBlockList,
        [array]$ExtAllowList,
        [bool]$ApplyEdge = $true,
        [switch]$DryRun,
        [scriptblock]$LogCallback = $null
    )

    if (-not $DryRun) {
        if (-not (Test-Path $ChromeRoot)) {
            New-Item -Path $ChromeRoot -Force | Out-Null
        }
    } else {
        Write-ChromeLog "[SIMULASI] Pastikan key $ChromeRoot tersedia." "SIMULASI" $LogCallback
    }

    Set-ChromeRegistryStringList -RootPath $ChromeRoot -SubKeyName "URLBlocklist"              -Items $BlockList    -DryRun:$DryRun -LogCallback $LogCallback
    Set-ChromeRegistryStringList -RootPath $ChromeRoot -SubKeyName "URLAllowlist"              -Items $AllowList    -DryRun:$DryRun -LogCallback $LogCallback
    Set-ChromeRegistryStringList -RootPath $ChromeRoot -SubKeyName "ExtensionInstallBlocklist" -Items $ExtBlockList -DryRun:$DryRun -LogCallback $LogCallback
    Set-ChromeRegistryStringList -RootPath $ChromeRoot -SubKeyName "ExtensionInstallAllowlist" -Items $ExtAllowList -DryRun:$DryRun -LogCallback $LogCallback

    # DWORD Policies Chrome
    $dwordPolicies = @{}
    if ($null -ne $ChromeConfig.safe_browsing_protection_level) {
        $dwordPolicies["SafeBrowsingProtectionLevel"] = [int]$ChromeConfig.safe_browsing_protection_level
    }
    if ($null -ne $ChromeConfig.download_restrictions) {
        $dwordPolicies["DownloadRestrictions"] = [int]$ChromeConfig.download_restrictions
    }
    $dwordPolicies["IncognitoModeAvailability"]  = if ($ChromeConfig.disable_incognito -eq $true)       { 1 } else { 0 }
    $dwordPolicies["BrowserGuestModeEnabled"]    = if ($ChromeConfig.disable_guest_mode -eq $true)      { 0 } else { 1 }
    $dwordPolicies["DeveloperToolsAvailability"] = if ($ChromeConfig.disable_developer_tools -eq $true) { 2 } else { 1 }
    $dwordPolicies["PasswordManagerEnabled"]     = if ($ChromeConfig.disable_password_manager -eq $true){ 0 } else { 1 }

    foreach ($policyName in $dwordPolicies.Keys) {
        $val = $dwordPolicies[$policyName]
        if ($DryRun) {
            Write-ChromeLog "[SIMULASI] Set Chrome Policy $policyName = $val pada $ChromeRoot" "SIMULASI" $LogCallback
        } else {
            Set-ItemProperty -Path $ChromeRoot -Name $policyName -Value $val -Type DWord -Force
        }
    }

    # Selaraskan ke Microsoft Edge agar Operator tidak bypass lewat Edge bawaan Windows
    if ($ApplyEdge) {
        if (-not $DryRun) {
            if (-not (Test-Path $EdgeRoot)) {
                New-Item -Path $EdgeRoot -Force | Out-Null
            }
        } else {
            Write-ChromeLog "[SIMULASI] Pastikan key $EdgeRoot tersedia." "SIMULASI" $LogCallback
        }

        Set-ChromeRegistryStringList -RootPath $EdgeRoot -SubKeyName "URLBlocklist"              -Items $BlockList    -DryRun:$DryRun -LogCallback $LogCallback
        Set-ChromeRegistryStringList -RootPath $EdgeRoot -SubKeyName "URLAllowlist"              -Items $AllowList    -DryRun:$DryRun -LogCallback $LogCallback
        Set-ChromeRegistryStringList -RootPath $EdgeRoot -SubKeyName "ExtensionInstallBlocklist" -Items $ExtBlockList -DryRun:$DryRun -LogCallback $LogCallback
        Set-ChromeRegistryStringList -RootPath $EdgeRoot -SubKeyName "ExtensionInstallAllowlist" -Items $ExtAllowList -DryRun:$DryRun -LogCallback $LogCallback

        $edgeDwords = @{
            "SmartScreenEnabled"         = 1
            "DownloadRestrictions"       = if ($null -ne $ChromeConfig.download_restrictions) { [int]$ChromeConfig.download_restrictions } else { 2 }
            "InPrivateModeAvailability"  = if ($ChromeConfig.disable_incognito -eq $true)       { 1 } else { 0 }
            "BrowserGuestModeEnabled"    = if ($ChromeConfig.disable_guest_mode -eq $true)      { 0 } else { 1 }
            "DeveloperToolsAvailability" = if ($ChromeConfig.disable_developer_tools -eq $true) { 2 } else { 1 }
            "PasswordManagerEnabled"     = if ($ChromeConfig.disable_password_manager -eq $true){ 0 } else { 1 }
        }
        foreach ($ep in $edgeDwords.Keys) {
            $ev = $edgeDwords[$ep]
            if ($DryRun) {
                Write-ChromeLog "[SIMULASI] Set Edge Policy $ep = $ev pada $EdgeRoot" "SIMULASI" $LogCallback
            } else {
                Set-ItemProperty -Path $EdgeRoot -Name $ep -Value $ev -Type DWord -Force
            }
        }
    }
}

# ==============================================================================
# FUNGSI BERSIHKAN POLICY CHROME & EDGE DARI SATU HIVE USER (PROMOSI -> SERVICE)
# ==============================================================================
function Clear-UserBrowserPolicy {
    <#
    .SYNOPSIS
        Menghapus kebijakan Chrome & Edge dari hive profil user tertentu (misal saat promosi Operator -> Service).
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Username,
        [switch]$DryRun,
        [scriptblock]$LogCallback = $null
    )

    $uObj = Get-LocalUser -Name $Username -ErrorAction SilentlyContinue
    if ($null -eq $uObj -or $null -eq $uObj.SID) { return $false }

    if ($DryRun) {
        Write-ChromeLog "[SIMULASI] Bersihkan kebijakan Chrome & Edge dari profil '$Username'." "SIMULASI" $LogCallback
        return $true
    }

    $removed = Invoke-WithChromeUserHive -UserSid $uObj.SID.Value -Username $Username -CreateProfileIfMissing:$false -LogCallback $LogCallback -ActionBlock {
        param($hiveRoot)
        $cRoot = Join-Path $hiveRoot $script:ChromePolicyRelPath
        $eRoot = Join-Path $hiveRoot $script:EdgePolicyRelPath
        $didAny = $false
        if (Test-Path $cRoot) { Remove-Item -Path $cRoot -Recurse -Force -ErrorAction SilentlyContinue; $didAny = $true }
        if (Test-Path $eRoot) { Remove-Item -Path $eRoot -Recurse -Force -ErrorAction SilentlyContinue; $didAny = $true }
        return $didAny
    }

    if ($removed -eq $true) {
        Write-ChromeLog "Kebijakan Chrome & Edge dilepas dari profil '$Username' (kini 100% bebas browsing)." "OK" $LogCallback
    }
    return $true
}

# ==============================================================================
# FUNGSI TERAPKAN KEBIJAKAN GOOGLE CHROME & EDGE (PER-ROLE OPERATOR v2.2.3)
# ==============================================================================
function Set-ChromePolicy {
    <#
    .SYNOPSIS
        Menerapkan kebijakan keamanan Google Chrome & Edge dari objek konfigurasi chrome_policy.
        Default v2.2.3 (apply_to_operators_only = true): HANYA diterapkan ke akun ber-Role Operator,
        sementara HKLM & akun Service dibersihkan agar Service bebas browsing 100%.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [PSObject]$ChromeConfig,

        [Parameter(Mandatory = $false)]
        [ValidateSet("Merge", "Replace")]
        [string]$ApplyMode = "Merge",

        [Parameter(Mandatory = $false)]
        [string]$OnlyUsername = "",

        [Parameter(Mandatory = $false)]
        [switch]$DryRun,

        [Parameter(Mandatory = $false)]
        [scriptblock]$LogCallback = $null
    )

    if (-not $DryRun -and -not (Test-ChromeIsAdmin)) {
        Write-ChromeLog "Gagal: Diperlukan hak akses Administrator untuk menerapkan kebijakan Browser." "ERROR" $LogCallback
        return $false
    }

    try {
        # Default v2.2.3: apply_to_operators_only = true (Service bebas browsing 100%)
        $operatorsOnly = $true
        if ($null -ne $ChromeConfig.apply_to_operators_only) {
            $operatorsOnly = [bool]$ChromeConfig.apply_to_operators_only
        }

        $applyEdge = $true
        if ($null -ne $ChromeConfig.apply_to_edge_also) {
            $applyEdge = [bool]$ChromeConfig.apply_to_edge_also
        }

        $mode = "whitelist_only"
        if ($null -ne $ChromeConfig.mode -and $ChromeConfig.mode -ne "") {
            $mode = $ChromeConfig.mode.ToString().Trim().ToLower()
        }

        $incomingAllow    = if ($null -ne $ChromeConfig.url_allowlist)       { @($ChromeConfig.url_allowlist) }       else { @() }
        $incomingBlock    = if ($null -ne $ChromeConfig.url_blocklist)       { @($ChromeConfig.url_blocklist) }       else { @() }
        $incomingExtAllow = if ($null -ne $ChromeConfig.extension_allowlist) { @($ChromeConfig.extension_allowlist) } else { @() }
        $extBlockList     = if ($ChromeConfig.block_all_extensions_by_default -eq $true) { @("*") } else { @() }

        # ======================================================================
        # JALUR UTAMA v2.2.3: KHUSUS ROLE OPERATOR (SERVICE 100% BEBAS BROWSING)
        # ======================================================================
        if ($operatorsOnly) {
            # 1. Simpan seed dari HKLM lama (bila migrasi v2.2.2 -> v2.2.3 dalam mode Merge)
            $legacyAllow    = @()
            $legacyBlock    = @()
            $legacyExtAllow = @()
            if ($ApplyMode -eq "Merge" -and (Test-Path $script:ChromePolicyRoot)) {
                $legacyAllow    = @(Get-ChromeRegistryStringList -RootPath $script:ChromePolicyRoot -SubKeyName "URLAllowlist")
                $legacyBlock    = @(Get-ChromeRegistryStringList -RootPath $script:ChromePolicyRoot -SubKeyName "URLBlocklist" | Where-Object { $_ -ne "*" })
                $legacyExtAllow = @(Get-ChromeRegistryStringList -RootPath $script:ChromePolicyRoot -SubKeyName "ExtensionInstallAllowlist")
            }

            # 2. Bersihkan kebijakan global HKLM & seluruh akun Service (bila bukan single-user OnlyUsername)
            if ($OnlyUsername -eq "") {
                $hadHklm = (Test-Path $script:ChromePolicyRoot) -or (Test-Path $script:EdgePolicyRoot)
                if ($hadHklm) {
                    if ($DryRun) {
                        Write-ChromeLog "[SIMULASI] Hapus kebijakan global HKLM Chrome/Edge agar akun Service bebas browsing 100%." "SIMULASI" $LogCallback
                    } else {
                        if (Test-Path $script:ChromePolicyRoot) { Remove-Item -Path $script:ChromePolicyRoot -Recurse -Force -ErrorAction SilentlyContinue }
                        if (Test-Path $script:EdgePolicyRoot)   { Remove-Item -Path $script:EdgePolicyRoot   -Recurse -Force -ErrorAction SilentlyContinue }
                        Write-ChromeLog "Kebijakan global HKLM Chrome & Edge dibersihkan -> akun Service kini 100% BEBAS browsing semua situs!" "OK" $LogCallback
                    }
                }

                # Pastikan tidak ada sisa policy di hive akun-akun Role Service (termasuk sesi aktif Service)
                $serviceUsers = @(Get-ChromeLocalUsersByRole -RoleFilter "Service")
                foreach ($su in $serviceUsers) {
                    Clear-UserBrowserPolicy -Username $su.Name -DryRun:$DryRun -LogCallback $LogCallback | Out-Null
                }
            }

            # 3. Tentukan target akun ber-Role Operator
            $targets = @()
            if ($OnlyUsername -ne "") {
                $uObj = Get-LocalUser -Name $OnlyUsername -ErrorAction SilentlyContinue
                if ($null -ne $uObj -and $null -ne $uObj.SID) {
                    $targets += New-Object PSObject -Property @{
                        Name    = $uObj.Name
                        SID     = $uObj.SID.Value
                        IsAdmin = $false
                        Enabled = [bool]$uObj.Enabled
                    }
                }
            } else {
                $targets = @(Get-ChromeLocalUsersByRole -RoleFilter "Operator")
            }

            if ($targets.Count -eq 0) {
                Write-ChromeLog "Belum ada akun ber-Role Operator di Windows. Buat akun Operator di Tab Manajemen User terlebih dahulu (akun Service tetap bebas browsing 100%)." "WARN" $LogCallback
                return $true
            }

            Write-ChromeLog "Menerapkan kebijakan Chrome & Edge KHUSUS Role Operator (Mode Simpan: $ApplyMode, Target: $(($targets | ForEach-Object { $_.Name }) -join ', '))..." "INFO" $LogCallback

            $appliedCount = 0
            $lastAllowCnt = 0
            $lastBlockCnt = 0
            $lastExtCnt   = 0

            foreach ($op in $targets) {
                if ($DryRun) {
                    $dryAllow = Merge-UniqueStringLists -Existing $legacyAllow -Incoming $incomingAllow
                    $dryBlock = if ($mode -eq "whitelist_only") { @("*") } else { Merge-UniqueStringLists -Existing $legacyBlock -Incoming $incomingBlock }
                    $dryExt   = Merge-UniqueStringLists -Existing $legacyExtAllow -Incoming $incomingExtAllow
                    Write-ChromeLog "[SIMULASI] Terapkan Chrome & Edge Policy ke hive profil Operator '$($op.Name)' (Mode=$mode, Block=$($dryBlock.Count), Allow=$($dryAllow.Count), ExtAllow=$($dryExt.Count))." "SIMULASI" $LogCallback
                    $appliedCount++
                    continue
                }

                $okUser = Invoke-WithChromeUserHive -UserSid $op.SID -Username $op.Name -CreateProfileIfMissing:$true -LogCallback $LogCallback -ActionBlock {
                    param($hiveRoot)
                    $cRoot = Join-Path $hiveRoot $script:ChromePolicyRelPath
                    $eRoot = Join-Path $hiveRoot $script:EdgePolicyRelPath

                    if ($ApplyMode -eq "Merge") {
                        $exAllow = @(Get-ChromeRegistryStringList -RootPath $cRoot -SubKeyName "URLAllowlist")
                        $seedAllow = Merge-UniqueStringLists -Existing $legacyAllow -Incoming $exAllow
                        $finalAllow = Merge-UniqueStringLists -Existing $seedAllow -Incoming $incomingAllow

                        $exExt = @(Get-ChromeRegistryStringList -RootPath $cRoot -SubKeyName "ExtensionInstallAllowlist")
                        $seedExt = Merge-UniqueStringLists -Existing $legacyExtAllow -Incoming $exExt
                        $finalExtAllow = Merge-UniqueStringLists -Existing $seedExt -Incoming $incomingExtAllow
                    } else {
                        $finalAllow    = Merge-UniqueStringLists -Existing @() -Incoming $incomingAllow
                        $finalExtAllow = Merge-UniqueStringLists -Existing @() -Incoming $incomingExtAllow
                    }

                    if ($mode -eq "whitelist_only") {
                        $finalBlock = @("*")
                    } else {
                        if ($ApplyMode -eq "Merge") {
                            $exBlock = @(Get-ChromeRegistryStringList -RootPath $cRoot -SubKeyName "URLBlocklist" | Where-Object { $_ -ne "*" })
                            $seedBlock = Merge-UniqueStringLists -Existing $legacyBlock -Incoming $exBlock
                            $finalBlock = Merge-UniqueStringLists -Existing $seedBlock -Incoming $incomingBlock
                        } else {
                            $finalBlock = Merge-UniqueStringLists -Existing @() -Incoming $incomingBlock
                        }
                    }

                    Write-BrowserPoliciesToRoot `
                        -ChromeRoot $cRoot `
                        -EdgeRoot $eRoot `
                        -ChromeConfig $ChromeConfig `
                        -BlockList $finalBlock `
                        -AllowList $finalAllow `
                        -ExtBlockList $extBlockList `
                        -ExtAllowList $finalExtAllow `
                        -ApplyEdge $applyEdge `
                        -DryRun:$false `
                        -LogCallback $LogCallback

                    return @{
                        Ok       = $true
                        AllowCnt = $finalAllow.Count
                        BlockCnt = $finalBlock.Count
                        ExtCnt   = $finalExtAllow.Count
                    }
                }

                if ($null -ne $okUser -and $okUser.Ok -eq $true) {
                    $appliedCount++
                    $lastAllowCnt = $okUser.AllowCnt
                    $lastBlockCnt = $okUser.BlockCnt
                    $lastExtCnt   = $okUser.ExtCnt
                    Write-ChromeLog "Policy Chrome & Edge BERHASIL ditulis ke profil Operator '$($op.Name)' (Block=$($okUser.BlockCnt), Allow=$($okUser.AllowCnt), ExtAllow=$($okUser.ExtCnt))." "OK" $LogCallback
                } else {
                    Write-ChromeLog "Gagal menulis policy browser ke profil Operator '$($op.Name)'." "WARN" $LogCallback
                }
            }

            if ($appliedCount -gt 0) {
                Write-ChromeLog "Selesai! Kebijakan Chrome & Edge aktif KHUSUS pada $appliedCount akun Operator (URLAllowlist=$lastAllowCnt, ExtAllow=$lastExtCnt). Akun Service 100% bebas browsing!" "OK" $LogCallback
                Write-ChromeLog "Tips: Jika Chrome/Edge sedang terbuka, tutup & buka ulang (atau buka 'chrome://policy' -> 'Reload policies') untuk langsung merasakan perubahan tanpa restart PC." "INFO" $LogCallback
                return $true
            }
            return $false
        }

        # ======================================================================
        # JALUR OPSIONAL (JIKA apply_to_operators_only = false): GLOBAL HKLM
        # ======================================================================
        Write-ChromeLog "Menerapkan kebijakan Google Chrome ke $script:ChromePolicyRoot (Mode Global HKLM, Simpan: $ApplyMode)..." "INFO" $LogCallback

        if ($ApplyMode -eq "Merge") {
            $existingAllow    = @(Get-ChromeRegistryStringList -RootPath $script:ChromePolicyRoot -SubKeyName "URLAllowlist")
            $allowList        = Merge-UniqueStringLists -Existing $existingAllow -Incoming $incomingAllow
            $existingExtAllow = @(Get-ChromeRegistryStringList -RootPath $script:ChromePolicyRoot -SubKeyName "ExtensionInstallAllowlist")
            $extAllowList     = Merge-UniqueStringLists -Existing $existingExtAllow -Incoming $incomingExtAllow
        } else {
            $allowList    = Merge-UniqueStringLists -Existing @() -Incoming $incomingAllow
            $extAllowList = Merge-UniqueStringLists -Existing @() -Incoming $incomingExtAllow
        }

        if ($mode -eq "whitelist_only") {
            $blockList = @("*")
        } else {
            if ($ApplyMode -eq "Merge") {
                $existingBlock = @(Get-ChromeRegistryStringList -RootPath $script:ChromePolicyRoot -SubKeyName "URLBlocklist" | Where-Object { $_ -ne "*" })
                $blockList = Merge-UniqueStringLists -Existing $existingBlock -Incoming $incomingBlock
            } else {
                $blockList = Merge-UniqueStringLists -Existing @() -Incoming $incomingBlock
            }
        }

        Write-BrowserPoliciesToRoot `
            -ChromeRoot $script:ChromePolicyRoot `
            -EdgeRoot $script:EdgePolicyRoot `
            -ChromeConfig $ChromeConfig `
            -BlockList $blockList `
            -AllowList $allowList `
            -ExtBlockList $extBlockList `
            -ExtAllowList $extAllowList `
            -ApplyEdge $applyEdge `
            -DryRun:$DryRun `
            -LogCallback $LogCallback

        Write-ChromeLog "Kebijakan Chrome & Edge (Global HKLM) BERHASIL diterapkan (Block=$($blockList.Count), Allow=$($allowList.Count), ExtAllow=$($extAllowList.Count))." "OK" $LogCallback
        return $true
    } catch {
        Write-ChromeLog "Gagal menerapkan kebijakan Browser: $($_.Exception.Message)" "ERROR" $LogCallback
        return $false
    }
}

# ==============================================================================
# FUNGSI HAPUS / KEMBALIKAN KEBIJAKAN GOOGLE CHROME & EDGE KE DEFAULT (SEMUA)
# ==============================================================================
function Reset-ChromePolicy {
    <#
    .SYNOPSIS
        Menghapus seluruh kebijakan Google Chrome & Edge baik di HKLM maupun di seluruh hive akun lokal.
    #>
    param(
        [Parameter(Mandatory = $false)]
        [switch]$DryRun,

        [Parameter(Mandatory = $false)]
        [scriptblock]$LogCallback = $null
    )

    if (-not $DryRun -and -not (Test-ChromeIsAdmin)) {
        Write-ChromeLog "Gagal: Diperlukan hak akses Administrator untuk mereset kebijakan Browser." "ERROR" $LogCallback
        return $false
    }

    try {
        $cleanedAny = $false

        # 1. Bersihkan HKLM (jika ada sisa versi lama atau mode global)
        $hasChrome = Test-Path $script:ChromePolicyRoot
        $hasEdge   = Test-Path $script:EdgePolicyRoot
        if ($hasChrome -or $hasEdge) {
            if ($DryRun) {
                if ($hasChrome) { Write-ChromeLog "[SIMULASI] Hapus seluruh key $script:ChromePolicyRoot" "SIMULASI" $LogCallback }
                if ($hasEdge)   { Write-ChromeLog "[SIMULASI] Hapus seluruh key $script:EdgePolicyRoot" "SIMULASI" $LogCallback }
            } else {
                if ($hasChrome) { Remove-Item -Path $script:ChromePolicyRoot -Recurse -Force -ErrorAction SilentlyContinue }
                if ($hasEdge)   { Remove-Item -Path $script:EdgePolicyRoot   -Recurse -Force -ErrorAction SilentlyContinue }
            }
            $cleanedAny = $true
        }

        # 2. Bersihkan seluruh hive akun lokal non-built-in (Operator & Service)
        $allLocalUsers = @(Get-ChromeLocalUsersByRole -RoleFilter "AllNonBuiltIn")
        foreach ($lu in $allLocalUsers) {
            if ($DryRun) {
                Write-ChromeLog "[SIMULASI] Hapus kebijakan Chrome & Edge dari hive profil '$($lu.Name)'." "SIMULASI" $LogCallback
                $cleanedAny = $true
            } else {
                $didUser = Invoke-WithChromeUserHive -UserSid $lu.SID -Username $lu.Name -CreateProfileIfMissing:$false -LogCallback $LogCallback -ActionBlock {
                    param($hiveRoot)
                    $cRoot = Join-Path $hiveRoot $script:ChromePolicyRelPath
                    $eRoot = Join-Path $hiveRoot $script:EdgePolicyRelPath
                    $did = $false
                    if (Test-Path $cRoot) { Remove-Item -Path $cRoot -Recurse -Force -ErrorAction SilentlyContinue; $did = $true }
                    if (Test-Path $eRoot) { Remove-Item -Path $eRoot -Recurse -Force -ErrorAction SilentlyContinue; $did = $true }
                    return $did
                }
                if ($didUser -eq $true) {
                    $cleanedAny = $true
                    Write-ChromeLog "Kebijakan Chrome & Edge pada profil '$($lu.Name)' dihapus." "OK" $LogCallback
                }
            }
        }

        if (-not $cleanedAny) {
            Write-ChromeLog "Tidak ditemukan kebijakan Google Chrome maupun Microsoft Edge di HKLM maupun profil user (sudah bersih)." "INFO" $LogCallback
        } elseif (-not $DryRun) {
            Write-ChromeLog "Seluruh kebijakan Google Chrome & Microsoft Edge (HKLM & semua akun) BERHASIL dikembalikan ke default." "OK" $LogCallback
        }
        return $true
    } catch {
        Write-ChromeLog "Gagal mereset kebijakan Browser: $($_.Exception.Message)" "ERROR" $LogCallback
        return $false
    }
}

# ==============================================================================
# EKSEKUSI LANGSUNG JIKA DIJALANKAN SEBAGAI SKRIP MANDIRI (BUKAN DOT-SOURCED)
# ==============================================================================
if ($MyInvocation.InvocationName -ne '.') {
    if ($Action -eq "Status") {
        $st = Get-ChromePolicyStatus
        Write-ChromeLog "Status Chrome Policy: Aktif=$($st.IsConfigured) | Cakupan=$($st.ScopeLabel) | Mode=$($st.ModeLabel) | Blocklist=$($st.BlocklistCount) | Allowlist=$($st.AllowlistCount) | EkstensiTerkunci=$($st.ExtensionsLocked)" "INFO"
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
