<#
.SYNOPSIS
    Modul Scanner Kondisi Aktual PC (Live State) untuk Windows 10/11 (Pro & Home).
.DESCRIPTION
    Membaca kondisi nyata (real-time) dari sistem Windows yang sedang berjalan sebagai patokan
    sinkronisasi 2-arah pada GUI v2.0:
      - Informasi OS, edisi Pro vs Home, Server vs Client, dan VirtualBox
      - Status aktual WSH, UAC, MSI, SMBv1, AutoRun, LLMNR, Ekstensi File, ExecutionPolicy, Office 2021
      - Status aktual USB Storage (USBSTOR, WriteProtect, RemovableStorageDevices)
      - Isi aktual Kebijakan Google Chrome di Registry (URL Allowlist, Blocklist, Ekstensi, Security flags)
      - Status aktual Windows Defender (PUA, CFA, daftar aplikasi CFA saat ini, ASR)
      - Aturan Windows Firewall (grup WinClientHardening + aturan custom non-bawaan Windows)
      - Daftar Akun Lokal beserta peran Administrator / Standard User
    Kompatibel 100% dengan Windows PowerShell 5.1.
#>

$script:ScannerFirewallGroup = "WinClientHardening"

# ==============================================================================
# FUNGSI BANTU SID GRUP LOKAL (AMAN UNTUK WINDOWS EN & ID)
# ==============================================================================
function Get-ScannerGroupNameBySid {
    param([string]$SidString)
    try {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($SidString)
        $nt  = $sid.Translate([System.Security.Principal.NTAccount]).Value
        if ($nt -match "\\") { return ($nt.Split("\")[1]) }
        return $nt
    } catch {
        if ($SidString -eq "S-1-5-32-544") { return "Administrators" }
        if ($SidString -eq "S-1-5-32-545") { return "Users" }
        return ""
    }
}

# ==============================================================================
# FUNGSI BANTU BACA DAFTAR STRING BERNOMOR DI REGISTRY CHROME
# ==============================================================================
function Read-RegistryListValues {
    param([string]$Path)
    $list = @()
    if (-not (Test-Path $Path)) { return $list }
    try {
        $key = Get-Item -Path $Path -ErrorAction Stop
        $names = $key.GetValueNames() | Sort-Object {
            $n = 0
            if ([int]::TryParse($_, [ref]$n)) { $n } else { 999999 }
        }
        foreach ($name in $names) {
            $val = $key.GetValue($name)
            if ($null -ne $val -and $val.ToString().Trim() -ne "") {
                $list += $val.ToString().Trim()
            }
        }
    } catch {}
    return $list
}

# ==============================================================================
# FUNGSI SCAN ATURAN FIREWALL (TOOLKIT + CUSTOM NON-BAWAAN WINDOWS)
# ==============================================================================
function Get-CustomFirewallRules {
    $results = @()
    try {
        $allRules = Get-NetFirewallRule -ErrorAction Stop
        foreach ($r in $allRules) {
            $isToolkit = ($r.Group -eq $script:ScannerFirewallGroup)
            $grp = ""
            if ($null -ne $r.Group) { $grp = $r.Group.ToString() }
            $isBuiltInSystem = ($grp -like "@*" -or $r.DisplayName -like "@*")

            if (-not $isToolkit -and $isBuiltInSystem) {
                continue
            }

            $portFilter = $null
            $appFilter  = $null
            try { $portFilter = $r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue } catch {}
            try { $appFilter  = $r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue } catch {}

            $proto = "Any"
            $lPort = "Any"
            $rPort = "Any"
            if ($null -ne $portFilter) {
                if ($null -ne $portFilter.Protocol)   { $proto = ($portFilter.Protocol -join ",") }
                if ($null -ne $portFilter.LocalPort)  { $lPort = ($portFilter.LocalPort -join ",") }
                if ($null -ne $portFilter.RemotePort) { $rPort = ($portFilter.RemotePort -join ",") }
            }

            $prog = "Any"
            if ($null -ne $appFilter -and $null -ne $appFilter.Program -and $appFilter.Program -ne "") {
                $prog = $appFilter.Program
            }

            $results += New-Object PSObject -Property @{
                Name          = $r.Name
                DisplayName   = $r.DisplayName
                Direction     = $r.Direction.ToString()
                Action        = $r.Action.ToString()
                Enabled       = ($r.Enabled.ToString() -eq "True")
                Group         = $grp
                Protocol      = $proto
                LocalPort     = $lPort
                RemotePort    = $rPort
                Program       = $prog
                IsToolkitRule = $isToolkit
            }
        }
    } catch {}
    return $results
}

# ==============================================================================
# FUNGSI UTAMA: SCAN SELURUH KONDISI AKTUAL SISTEM (LIVE STATE)
# ==============================================================================
function Get-LiveSystemState {
    param(
        [switch]$IncludeFirewallRules
    )

    # 1. Info Lingkungan & OS
    $isAdmin = $false
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        $isAdmin = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { $isAdmin = $false }

    $os   = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cs   = Get-CimInstance -ClassName Win32_ComputerSystem  -ErrorAction SilentlyContinue
    $bios = Get-CimInstance -ClassName Win32_BIOS            -ErrorAction SilentlyContinue
    $cv   = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue

    $editionId   = "Unknown"
    $productName = "Windows"
    $buildNumber = 0
    if ($null -ne $cv) {
        if ($null -ne $cv.EditionID)    { $editionId   = $cv.EditionID }
        if ($null -ne $cv.ProductName)  { $productName = $cv.ProductName }
        if ($null -ne $cv.CurrentBuild) { $buildNumber = [int]$cv.CurrentBuild }
    }
    if ($buildNumber -eq 0 -and $null -ne $os) { $buildNumber = [int]$os.BuildNumber }

    $osFamily = "Windows 10"
    if ($buildNumber -ge 22000) { $osFamily = "Windows 11" }
    elseif ($buildNumber -lt 10240 -and $buildNumber -gt 0) { $osFamily = "Windows Lama" }

    $productType = 1
    if ($null -ne $os) { $productType = [int]$os.ProductType }
    $isServer = ($productType -ne 1)
    $isHome   = ($editionId -match "^Core")
    $edCat    = if ($isHome) { "Home" } else { "Pro/Enterprise/Education" }

    $isVbox = $false
    $hwStr = ""
    if ($null -ne $cs)   { $hwStr += " " + $cs.Manufacturer + " " + $cs.Model }
    if ($null -ne $bios) { $hwStr += " " + $bios.Manufacturer + " " + $bios.SerialNumber + " " + $bios.SMBIOSBIOSVersion }
    if ($hwStr -match "VirtualBox|VBOX|innotek") { $isVbox = $true }

    $envInfo = New-Object PSObject -Property @{
        ComputerName    = $env:COMPUTERNAME
        CurrentUser     = $env:USERNAME
        OsFamily        = $osFamily
        ProductName     = $productName
        BuildNumber     = $buildNumber
        EditionID       = $editionId
        EditionCategory = $edCat
        IsHomeEdition   = $isHome
        IsServer        = $isServer
        ProductType     = $productType
        IsVirtualBox    = $isVbox
        IsAdmin         = $isAdmin
    }

    # 2. Status Hardening Registry & Sistem
    $wshDisabled = $false
    $wshKey = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings" -Name "Enabled" -ErrorAction SilentlyContinue
    if ($null -ne $wshKey -and $null -ne $wshKey.Enabled -and [int]$wshKey.Enabled -eq 0) { $wshDisabled = $true }

    $uacKey = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue
    $uacLua   = if ($null -ne $uacKey -and $null -ne $uacKey.EnableLUA)                  { [int]$uacKey.EnableLUA } else { 1 }
    $uacAdmin = if ($null -ne $uacKey -and $null -ne $uacKey.ConsentPromptBehaviorAdmin) { [int]$uacKey.ConsentPromptBehaviorAdmin } else { 5 }
    $uacUser  = if ($null -ne $uacKey -and $null -ne $uacKey.ConsentPromptBehaviorUser)  { [int]$uacKey.ConsentPromptBehaviorUser } else { 3 }
    $uacDesk  = if ($null -ne $uacKey -and $null -ne $uacKey.PromptOnSecureDesktop)      { [int]$uacKey.PromptOnSecureDesktop } else { 1 }
    $uacHardened = ($uacLua -eq 1 -and $uacAdmin -eq 2 -and $uacUser -eq 1 -and $uacDesk -eq 1)

    $msiDisabled = $false
    $msiKey = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer" -ErrorAction SilentlyContinue
    if ($null -ne $msiKey -and $null -ne $msiKey.DisableMSI -and [int]$msiKey.DisableMSI -ge 1) { $msiDisabled = $true }

    $smb1Disabled = $false
    $smbKey = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "SMB1" -ErrorAction SilentlyContinue
    if ($null -ne $smbKey -and $null -ne $smbKey.SMB1 -and [int]$smbKey.SMB1 -eq 0) { $smb1Disabled = $true }

    $autoRunDisabled = $false
    $expKey = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -ErrorAction SilentlyContinue
    if ($null -ne $expKey -and $null -ne $expKey.NoDriveTypeAutoRun -and [int]$expKey.NoDriveTypeAutoRun -eq 255) { $autoRunDisabled = $true }

    $llmnrDisabled = $false
    $dnsKey = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -ErrorAction SilentlyContinue
    if ($null -ne $dnsKey -and $null -ne $dnsKey.EnableMulticast -and [int]$dnsKey.EnableMulticast -eq 0) { $llmnrDisabled = $true }

    $showExt = $false
    $advKey = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" -Name "HideFileExt" -ErrorAction SilentlyContinue
    if ($null -ne $advKey -and $null -ne $advKey.HideFileExt -and [int]$advKey.HideFileExt -eq 0) { $showExt = $true }

    $execPol = "Undefined"
    try { $execPol = (Get-ExecutionPolicy -Scope LocalMachine -ErrorAction Stop).ToString() } catch {}

    # Cek Office 2021 (16.0) Macro Policy
    $officeHardened = $false
    $offCheck = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Office\16.0\Excel\Security" -ErrorAction SilentlyContinue
    if ($null -eq $offCheck) {
        $offCheck = Get-ItemProperty -Path "HKCU:\Software\Policies\Microsoft\Office\16.0\Excel\Security" -ErrorAction SilentlyContinue
    }
    if ($null -ne $offCheck -and $null -ne $offCheck.blockcontentexecutionfrominternet -and [int]$offCheck.blockcontentexecutionfrominternet -eq 1) {
        $officeHardened = $true
    }

    $hardeningInfo = New-Object PSObject -Property @{
        WshDisabled          = $wshDisabled
        UacHardened          = $uacHardened
        UacEnableLua         = $uacLua
        UacAdminPrompt       = $uacAdmin
        UacUserPrompt        = $uacUser
        UacSecureDesktop     = $uacDesk
        MsiDisabledNonAdmin  = $msiDisabled
        Smb1Disabled         = $smb1Disabled
        AutoRunDisabled      = $autoRunDisabled
        LlmnrDisabled        = $llmnrDisabled
        ShowFileExtensions   = $showExt
        ExecutionPolicy      = $execPol
        OfficeMacroHardened  = $officeHardened
    }

    # 3. Status USB Storage
    $usbStart = 3; $wp = 0; $dRead = 0; $dWrite = 0
    $kUsb = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" -Name "Start" -ErrorAction SilentlyContinue
    if ($null -ne $kUsb -and $null -ne $kUsb.Start) { $usbStart = [int]$kUsb.Start }
    $kWp = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies" -Name "WriteProtect" -ErrorAction SilentlyContinue
    if ($null -ne $kWp -and $null -ne $kWp.WriteProtect) { $wp = [int]$kWp.WriteProtect }
    $kRem = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" -ErrorAction SilentlyContinue
    if ($null -ne $kRem) {
        if ($null -ne $kRem.Deny_Read)  { $dRead  = [int]$kRem.Deny_Read }
        if ($null -ne $kRem.Deny_Write) { $dWrite = [int]$kRem.Deny_Write }
    }
    $usbMode = "Enable"
    if ($usbStart -eq 4 -or ($dRead -eq 1 -and $dWrite -eq 1)) { $usbMode = "Disable" }
    elseif ($wp -eq 1 -or $dWrite -eq 1) { $usbMode = "ReadOnly" }

    $usbInfo = New-Object PSObject -Property @{
        Mode         = $usbMode
        UsbStorStart = $usbStart
        WriteProtect = $wp
        DenyRead     = $dRead
        DenyWrite    = $dWrite
    }

    # 4. Status & Isi Aktual Google Chrome & Edge Policy (v2.2.3: Per-Role Operator + deteksi HKLM lama)
    if (Get-Command Get-ChromePolicyStatus -ErrorAction SilentlyContinue) {
        $chrLive = Get-ChromePolicyStatus
        $chromeInfo = New-Object PSObject -Property @{
            IsConfigured         = [bool]$chrLive.IsConfigured
            EdgeConfigured       = [bool]$chrLive.EdgeConfigured
            Scope                = [string]$chrLive.Scope
            ScopeLabel           = [string]$chrLive.ScopeLabel
            HasLegacyHklm        = [bool]$chrLive.HasLegacyHklm
            OperatorCount        = [int]$chrLive.OperatorCount
            Mode                 = [string]$chrLive.Mode
            UrlAllowlist         = @($chrLive.UrlAllowlist)
            UrlBlocklist         = @($chrLive.UrlBlocklist)
            ExtensionBlockAll    = [bool]$chrLive.ExtensionBlockAll
            ExtensionAllowlist   = @($chrLive.ExtensionAllowlist)
            SafeBrowsingLevel    = [int]$chrLive.SafeBrowsingLevel
            DownloadRestrictions = [int]$chrLive.DownloadRestrictions
            DisableIncognito     = [bool]$chrLive.DisableIncognito
            DisableGuestMode     = [bool]$chrLive.DisableGuestMode
            DisableDevTools      = [bool]$chrLive.DisableDevTools
            DisablePasswordMgr   = [bool]$chrLive.DisablePasswordMgr
        }
    } else {
        $chrRoot = "HKLM:\SOFTWARE\Policies\Google\Chrome"
        $chrConfigured = $false
        $chrMode = "blacklist_specific"
        $chrAllow = @()
        $chrBlock = @()
        $chrExtBlock = @()
        $chrExtAllow = @()
        $chrSafeBrowsing = 2
        $chrDownloads    = 2
        $chrNoIncog      = $false
        $chrNoGuest      = $false
        $chrNoDevTools   = $false
        $chrNoPassMgr    = $false

        if (Test-Path $chrRoot) {
            $chrAllow    = Read-RegistryListValues -Path (Join-Path $chrRoot "URLAllowlist")
            $chrBlock    = Read-RegistryListValues -Path (Join-Path $chrRoot "URLBlocklist")
            $chrExtBlock = Read-RegistryListValues -Path (Join-Path $chrRoot "ExtensionInstallBlocklist")
            $chrExtAllow = Read-RegistryListValues -Path (Join-Path $chrRoot "ExtensionInstallAllowlist")

            if ($chrBlock -contains "*") {
                $chrMode = "whitelist_only"
            }

            $chrProps = Get-ItemProperty -Path $chrRoot -ErrorAction SilentlyContinue
            if ($null -ne $chrProps) {
                if ($null -ne $chrProps.SafeBrowsingProtectionLevel) { $chrSafeBrowsing = [int]$chrProps.SafeBrowsingProtectionLevel; $chrConfigured = $true }
                if ($null -ne $chrProps.DownloadRestrictions)        { $chrDownloads    = [int]$chrProps.DownloadRestrictions; $chrConfigured = $true }
                if ($null -ne $chrProps.IncognitoModeAvailability)   { $chrNoIncog      = ([int]$chrProps.IncognitoModeAvailability -eq 1); $chrConfigured = $true }
                if ($null -ne $chrProps.BrowserGuestModeEnabled)     { $chrNoGuest      = ([int]$chrProps.BrowserGuestModeEnabled -eq 0); $chrConfigured = $true }
                if ($null -ne $chrProps.DeveloperToolsAvailability)  { $chrNoDevTools   = ([int]$chrProps.DeveloperToolsAvailability -eq 2); $chrConfigured = $true }
                if ($null -ne $chrProps.PasswordManagerEnabled)      { $chrNoPassMgr    = ([int]$chrProps.PasswordManagerEnabled -eq 0); $chrConfigured = $true }
            }
            if ($chrAllow.Count -gt 0 -or $chrBlock.Count -gt 0 -or $chrExtBlock.Count -gt 0) {
                $chrConfigured = $true
            }
        }

        $chromeInfo = New-Object PSObject -Property @{
            IsConfigured         = $chrConfigured
            EdgeConfigured       = (Test-Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge")
            Scope                = if ($chrConfigured) { "GlobalHKLM" } else { "None" }
            ScopeLabel           = if ($chrConfigured) { "Global HKLM (Lama)" } else { "Belum Diatur" }
            HasLegacyHklm        = $chrConfigured
            OperatorCount        = 0
            Mode                 = $chrMode
            UrlAllowlist         = $chrAllow
            UrlBlocklist         = $chrBlock
            ExtensionBlockAll    = ($chrExtBlock -contains "*")
            ExtensionAllowlist   = $chrExtAllow
            SafeBrowsingLevel    = $chrSafeBrowsing
            DownloadRestrictions = $chrDownloads
            DisableIncognito     = $chrNoIncog
            DisableGuestMode     = $chrNoGuest
            DisableDevTools      = $chrNoDevTools
            DisablePasswordMgr   = $chrNoPassMgr
        }
    }

    # 5. Status & Daftar Aktual Windows Defender
    $defAvail   = $false
    $defRunning = $false
    $puaEnabled = $false
    $cfaMode    = "Disabled"
    $cfaApps    = @()
    $asrIds     = @()
    $asrActions = @()

    $svc = Get-Service -Name "WinDefend" -ErrorAction SilentlyContinue
    if ($null -ne $svc -and $svc.Status -eq "Running") { $defRunning = $true }

    if ($defRunning -and (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
        try {
            $mp = Get-MpPreference -ErrorAction Stop
            $defAvail = $true
            $puaEnabled = ([int]$mp.PUAProtection -eq 1)
            switch ([int]$mp.EnableControlledFolderAccess) {
                1 { $cfaMode = "Enabled" }
                2 { $cfaMode = "AuditMode" }
                default { $cfaMode = "Disabled" }
            }
            if ($null -ne $mp.ControlledFolderAccessAllowedApplications) {
                $cfaApps = @($mp.ControlledFolderAccessAllowedApplications | Where-Object { $_ -ne $null -and $_ -ne "" })
            }
            if ($null -ne $mp.AttackSurfaceReductionRules_Ids) {
                $asrIds = @($mp.AttackSurfaceReductionRules_Ids)
            }
            if ($null -ne $mp.AttackSurfaceReductionRules_Actions) {
                $asrActions = @($mp.AttackSurfaceReductionRules_Actions | ForEach-Object { $_.ToString() })
            }
        } catch {}
    }

    $defenderInfo = New-Object PSObject -Property @{
        Available      = $defAvail
        ServiceRunning = $defRunning
        PuaEnabled     = $puaEnabled
        CfaMode        = $cfaMode
        CfaAllowedApps = $cfaApps
        AsrIds         = $asrIds
        AsrActions     = $asrActions
    }

    # 6. Status Windows Firewall
    $fwAllEnabled = $false
    $fwSummary    = "Tidak Terbaca"
    $fwRules      = @()
    $fwToolkitCnt = 0
    try {
        $profiles = Get-NetFirewallProfile -ErrorAction Stop
        $offCnt = @($profiles | Where-Object { $_.Enabled -ne $true }).Count
        $fwAllEnabled = ($offCnt -eq 0)
        $fwSummary = if ($fwAllEnabled) { "Aktif (Semua Profil)" } else { "Sebagian Nonaktif ($offCnt profil)" }

        $tkRules = Get-NetFirewallRule -Group $script:ScannerFirewallGroup -ErrorAction SilentlyContinue
        if ($null -ne $tkRules) { $fwToolkitCnt = @($tkRules).Count }

        if ($IncludeFirewallRules) {
            $fwRules = Get-CustomFirewallRules
        }
    } catch {}

    $firewallInfo = New-Object PSObject -Property @{
        AllProfilesEnabled = $fwAllEnabled
        Summary            = $fwSummary
        ToolkitRulesCount  = $fwToolkitCnt
        CustomRules        = $fwRules
    }

    # 7. Daftar Aktual Akun Lokal
    $usersList = @()
    try {
        $adminGrpName = Get-ScannerGroupNameBySid -SidString "S-1-5-32-544"
        $adminMembers = @()
        try {
            $adminMembers = @(Get-LocalGroupMember -Group $adminGrpName -ErrorAction Stop | ForEach-Object { $_.Name })
        } catch {}

        $localUsers = Get-LocalUser -ErrorAction Stop
        foreach ($u in $localUsers) {
            $isAdm = $false
            foreach ($am in $adminMembers) {
                if ($am -match "(^|\\)$([regex]::Escape($u.Name))$") { $isAdm = $true; break }
            }
            $sidStr = ""
            if ($null -ne $u.SID) { $sidStr = $u.SID.Value }
            $isBuiltIn = ($sidStr -match "-(500|501|503|504)$" -or $u.Name -in @("Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount"))

            $usersList += New-Object PSObject -Property @{
                Name          = $u.Name
                FullName      = if ($null -ne $u.FullName) { $u.FullName } else { "" }
                Enabled       = [bool]$u.Enabled
                Description   = if ($null -ne $u.Description) { $u.Description } else { "" }
                IsAdmin       = $isAdm
                Role          = if ($isAdm) { "Service" } else { "Operator" }
                IsCurrentUser = ($u.Name -ieq $env:USERNAME)
                IsBuiltIn     = $isBuiltIn
                SID           = $sidStr
            }
        }
    } catch {}

    return New-Object PSObject -Property @{
        ScannedAt   = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
        Environment = $envInfo
        Hardening   = $hardeningInfo
        Usb         = $usbInfo
        Chrome      = $chromeInfo
        Defender    = $defenderInfo
        Firewall    = $firewallInfo
        Users       = $usersList
    }
}
