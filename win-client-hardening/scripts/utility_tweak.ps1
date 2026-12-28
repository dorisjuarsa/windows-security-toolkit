<#
.SYNOPSIS
    Modul Optimasi & Utility Windows 10/11 (Pro & Home) - Berbasis Live State 2-Arah.
.DESCRIPTION
    Menyediakan 6 optimasi performa & tampilan kantor yang 100% aman, berbasis Registry
    resmi Windows, reversibel (bisa diaktifkan/dikembalikan ke default kapan saja),
    dan otomatis diterapkan ke akun Service (aktif) serta seluruh akun ber-Role Operator:
      1. Matikan Animasi Jendela (Minimize/Maximize & Taskbar, font tetap tajam)
      2. Sembunyikan Kotak Pencarian di Taskbar
      3. Matikan News & Interests (Win 10) / Widgets (Win 11)
      4. Matikan Pencarian Web / Bing di Start Menu
      5. Matikan Tips & Iklan Windows (Start/Settings/Lock Screen)
      6. Matikan Xbox Game Bar & Game DVR
      7. Optimasi Printer Jaringan (Matikan SNMP Status Enabled & Enable Bidirectional Support)
      8. Mode Server Lokal / Anti-Sleep (Never Sleep & Hibernate, USB Suspend Off, atur waktu Matikan Monitor)
#>

function Write-UtilLog {
    param(
        [string]$Message,
        [ValidateSet("INFO", "OK", "WARN", "ERROR", "SIMULASI")]
        [string]$Level = "INFO",
        [scriptblock]$Callback = $null
    )

    if ($null -ne $Callback) {
        & $Callback "[UTILITY] $Message" $Level
    } else {
        Write-Host "[$Level] [UTILITY] $Message"
    }
}

function Get-UtilityRegValue {
    param(
        [string]$Path,
        [string]$Name,
        $Default = $null
    )
    try {
        if (Test-Path $Path) {
            $p = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
            if ($null -ne $p -and $null -ne $p.$Name) { return $p.$Name }
        }
    } catch {}
    return $Default
}

function Get-PowerCfgAcSeconds {
    param(
        [string]$SubGroupGuid,
        [string]$SettingGuid,
        [int]$DefaultSeconds = -1
    )
    try {
        $lines = & powercfg.exe /query SCHEME_CURRENT $SubGroupGuid $SettingGuid 2>$null
        foreach ($ln in $lines) {
            if ($ln -match "AC" -and $ln -match "0x([0-9a-fA-F]+)") {
                return [Convert]::ToInt32($Matches[1], 16)
            }
        }
    } catch {}
    return $DefaultSeconds
}

# ==============================================================================
# SCAN KONDISI LIVE 8 OPTIMASI WINDOWS SAAT INI (2-ARAH)
# ==============================================================================
function Get-UtilityTweakLiveState {
    # 1. Animasi Jendela
    $minAnim = Get-UtilityRegValue -Path "HKCU:\Control Panel\Desktop\WindowMetrics" -Name "MinAnimate" -Default "1"
    $taskAnim = Get-UtilityRegValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" -Name "TaskbarAnimations" -Default 1
    $animDisabled = (([string]$minAnim) -eq "0" -or ([int]$taskAnim) -eq 0)

    # 2. Kotak Pencarian di Taskbar
    $searchMode = Get-UtilityRegValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Search" -Name "SearchboxTaskbarMode" -Default 2
    $searchHidden = (([int]$searchMode) -eq 0)

    # 3. News & Interests (Win 10) / Widgets (Win 11)
    $feedsPol  = Get-UtilityRegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds" -Name "EnableFeeds" -Default 1
    $dshPol    = Get-UtilityRegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Dsh" -Name "AllowNewsAndInterests" -Default 1
    $feedsView = Get-UtilityRegValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Feeds" -Name "ShellFeedsTaskbarViewMode" -Default 0
    $newsDisabled = (([int]$feedsPol) -eq 0 -or ([int]$dshPol) -eq 0 -or ([int]$feedsView) -eq 2)

    # 4. Pencarian Web / Bing di Start Menu
    $bingLm   = Get-UtilityRegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer" -Name "DisableSearchBoxSuggestions" -Default 0
    $bingCu   = Get-UtilityRegValue -Path "HKCU:\Software\Policies\Microsoft\Windows\Explorer" -Name "DisableSearchBoxSuggestions" -Default 0
    $bingEn   = Get-UtilityRegValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Search" -Name "BingSearchEnabled" -Default 1
    $bingDisabled = (([int]$bingLm) -eq 1 -or ([int]$bingCu) -eq 1 -or ([int]$bingEn) -eq 0)

    # 5. Tips & Iklan Windows
    $ccCons   = Get-UtilityRegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent" -Name "DisableWindowsConsumerFeatures" -Default 0
    $softLand = Get-UtilityRegValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" -Name "SoftLandingEnabled" -Default 1
    $tipsDisabled = (([int]$ccCons) -eq 1 -or ([int]$softLand) -eq 0)

    # 6. Xbox Game Bar & Game DVR
    $dvrPol   = Get-UtilityRegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR" -Name "AllowGameDVR" -Default 1
    $dvrApp   = Get-UtilityRegValue -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR" -Name "AppCaptureEnabled" -Default 1
    $gameDisabled = (([int]$dvrPol) -eq 0 -or ([int]$dvrApp) -eq 0)

    # 7. Optimasi Printer Jaringan (SNMP Status Enabled = 0 pada TCP/IP Port & EnableBIDI = False pada Printer)
    $printerOptActive = $false
    $printerDetail    = "Belum ada printer LAN/fisik"
    try {
        $tcpPortRoot = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports"
        $tcpPorts = @()
        if (Test-Path $tcpPortRoot) {
            $tcpPorts = @(Get-ChildItem -Path $tcpPortRoot -ErrorAction SilentlyContinue)
        }
        $snmpOnCount = 0
        foreach ($tp in $tcpPorts) {
            $se = Get-UtilityRegValue -Path $tp.PSPath -Name "SNMP Enabled" -Default 0
            if ([int]$se -ne 0) { $snmpOnCount++ }
        }

        $virtNames = @("Microsoft Print to PDF", "Microsoft XPS Document Writer", "Fax", "OneNote for Windows 10", "OneNote (Desktop)", "Send To OneNote 2016")
        $realPrinters = @(Get-CimInstance -ClassName Win32_Printer -ErrorAction SilentlyContinue | Where-Object { $virtNames -notcontains $_.Name })
        $bidiOnCount = 0
        foreach ($pr in $realPrinters) {
            if ($pr.EnableBIDI -eq $true) { $bidiOnCount++ }
        }

        if ($tcpPorts.Count -gt 0 -or $realPrinters.Count -gt 0) {
            if ($snmpOnCount -eq 0 -and $bidiOnCount -eq 0) {
                $printerOptActive = $true
                $printerDetail = ("Aktif ({0} Port TCP/IP, {1} Printer)" -f $tcpPorts.Count, $realPrinters.Count)
            } else {
                $printerDetail = ("SNMP Aktif: {0}, BiDi Aktif: {1}" -f $snmpOnCount, $bidiOnCount)
            }
        }
    } catch {}

    # 8. Pengaturan Daya / Anti-Sleep (Sleep AC = 0 / Never, sambil atur Matikan Monitor)
    $sleepAcSec   = Get-PowerCfgAcSeconds -SubGroupGuid "238c9fa8-0aad-41ed-83f4-97be242c8f20" -SettingGuid "29f6c1db-86da-48c5-9f05-b07e883d827e" -DefaultSeconds 1800
    $displayAcSec = Get-PowerCfgAcSeconds -SubGroupGuid "7516b95f-f776-4464-8c53-06167f40cc99" -SettingGuid "3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e" -DefaultSeconds 600
    $preventSleep = ($sleepAcSec -eq 0)
    $displayMins  = if ($displayAcSec -ge 0) { [int][Math]::Round($displayAcSec / 60) } else { 10 }
    $dispLbl      = if ($displayMins -eq 0) { "Layar Selalu Nyala" } else { "Layar $displayMins mnt" }
    $powerDetail  = if ($preventSleep) {
        "Never Sleep | $dispLbl"
    } else {
        $slpMin = if ($sleepAcSec -gt 0) { [int][Math]::Round($sleepAcSec / 60) } else { 30 }
        "Sleep $slpMin mnt | $dispLbl"
    }

    $activeCount = 0
    foreach ($flag in @($animDisabled, $searchHidden, $newsDisabled, $bingDisabled, $tipsDisabled, $gameDisabled, $printerOptActive, $preventSleep)) {
        if ($flag) { $activeCount++ }
    }

    return New-Object PSObject -Property @{
        DisableAnimations       = [bool]$animDisabled
        HideTaskbarSearch       = [bool]$searchHidden
        DisableNewsWidgets      = [bool]$newsDisabled
        DisableBingSearch       = [bool]$bingDisabled
        DisableTipsAds          = [bool]$tipsDisabled
        DisableGameBarDvr       = [bool]$gameDisabled
        OptimizeNetworkPrinters = [bool]$printerOptActive
        PrinterDetail           = $printerDetail
        PreventSleep            = [bool]$preventSleep
        DisplayTimeoutMinutes   = $displayMins
        PowerDetail             = $powerDetail
        ActiveCount             = $activeCount
        TotalCount              = 8
    }
}

# ==============================================================================
# HELPER TERAPKAN KEBIJAKAN USER-HIVE (UNTUK HKCU AKTIF MAUPUN NTUSER.DAT OPERATOR)
# ==============================================================================
function Set-UtilityTweaksOnHive {
    param(
        [string]$HiveRoot,
        [bool]$DisableAnimations,
        [bool]$HideTaskbarSearch,
        [bool]$DisableNewsWidgets,
        [bool]$DisableBingSearch,
        [bool]$DisableTipsAds,
        [bool]$DisableGameBarDvr
    )

    # 1. Animasi Jendela (pertahankan FontSmoothing=2 agar teks Accurate/Office tetap tajam)
    $wmPath  = Join-Path $HiveRoot "Control Panel\Desktop\WindowMetrics"
    $dkPath  = Join-Path $HiveRoot "Control Panel\Desktop"
    $advPath = Join-Path $HiveRoot "Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
    if (-not (Test-Path $wmPath))  { New-Item -Path $wmPath  -Force | Out-Null }
    if (-not (Test-Path $dkPath))  { New-Item -Path $dkPath  -Force | Out-Null }
    if (-not (Test-Path $advPath)) { New-Item -Path $advPath -Force | Out-Null }

    if ($DisableAnimations) {
        Set-ItemProperty -Path $wmPath  -Name "MinAnimate"        -Value "0" -Type String -Force
        Set-ItemProperty -Path $dkPath  -Name "MenuShowDelay"     -Value "0" -Type String -Force
        Set-ItemProperty -Path $dkPath  -Name "FontSmoothing"     -Value "2" -Type String -Force
        Set-ItemProperty -Path $advPath -Name "TaskbarAnimations" -Value 0   -Type DWord  -Force
        Set-ItemProperty -Path $advPath -Name "ListviewAlphaSelect" -Value 0 -Type DWord  -Force
    } else {
        Set-ItemProperty -Path $wmPath  -Name "MinAnimate"        -Value "1"   -Type String -Force
        Set-ItemProperty -Path $dkPath  -Name "MenuShowDelay"     -Value "400" -Type String -Force
        Set-ItemProperty -Path $advPath -Name "TaskbarAnimations" -Value 1     -Type DWord  -Force
        Set-ItemProperty -Path $advPath -Name "ListviewAlphaSelect" -Value 1   -Type DWord  -Force
    }

    # 2. Sembunyikan Kotak Pencarian Taskbar
    $srchPath = Join-Path $HiveRoot "Software\Microsoft\Windows\CurrentVersion\Search"
    if (-not (Test-Path $srchPath)) { New-Item -Path $srchPath -Force | Out-Null }
    if ($HideTaskbarSearch) {
        Set-ItemProperty -Path $srchPath -Name "SearchboxTaskbarMode" -Value 0 -Type DWord -Force
    } else {
        Set-ItemProperty -Path $srchPath -Name "SearchboxTaskbarMode" -Value 2 -Type DWord -Force
    }

    # 3. News & Interests / Widgets (sisi user - best effort karena Win 10/11 mengunci ACL key Feeds; HKLM Policy sudah mematikan penuh)
    $feedsPath = Join-Path $HiveRoot "Software\Microsoft\Windows\CurrentVersion\Feeds"
    if (-not (Test-Path $feedsPath)) { New-Item -Path $feedsPath -Force -ErrorAction SilentlyContinue | Out-Null }
    if ($DisableNewsWidgets) {
        Set-ItemProperty -Path $feedsPath -Name "ShellFeedsTaskbarViewMode" -Value 2 -Type DWord -Force -ErrorAction SilentlyContinue
        Set-ItemProperty -Path $feedsPath -Name "IsFeedsAvailable"          -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
    } else {
        Set-ItemProperty -Path $feedsPath -Name "ShellFeedsTaskbarViewMode" -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $feedsPath -Name "IsFeedsAvailable" -ErrorAction SilentlyContinue
    }

    # 4. Pencarian Web / Bing di Start Menu (sisi user)
    $expPolPath = Join-Path $HiveRoot "Software\Policies\Microsoft\Windows\Explorer"
    if ($DisableBingSearch) {
        if (-not (Test-Path $expPolPath)) { New-Item -Path $expPolPath -Force | Out-Null }
        Set-ItemProperty -Path $expPolPath -Name "DisableSearchBoxSuggestions" -Value 1 -Type DWord -Force
        Set-ItemProperty -Path $srchPath   -Name "BingSearchEnabled"           -Value 0 -Type DWord -Force
    } else {
        if (Test-Path $expPolPath) {
            Remove-ItemProperty -Path $expPolPath -Name "DisableSearchBoxSuggestions" -ErrorAction SilentlyContinue
        }
        Remove-ItemProperty -Path $srchPath -Name "BingSearchEnabled" -ErrorAction SilentlyContinue
    }

    # 5. Tips & Iklan Windows (sisi user)
    $cdmPath = Join-Path $HiveRoot "Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
    if (-not (Test-Path $cdmPath)) { New-Item -Path $cdmPath -Force | Out-Null }
    $adKeys = @(
        "SoftLandingEnabled",
        "SystemPaneSuggestionsEnabled",
        "SilentInstalledAppsEnabled",
        "SubscribedContent-338388Enabled",
        "SubscribedContent-338389Enabled",
        "SubscribedContent-338393Enabled",
        "SubscribedContent-353694Enabled",
        "SubscribedContent-353696Enabled",
        "SubscribedContent-310093Enabled"
    )
    if ($DisableTipsAds) {
        foreach ($ak in $adKeys) {
            Set-ItemProperty -Path $cdmPath -Name $ak -Value 0 -Type DWord -Force
        }
    } else {
        Set-ItemProperty -Path $cdmPath -Name "SoftLandingEnabled"            -Value 1 -Type DWord -Force
        Set-ItemProperty -Path $cdmPath -Name "SystemPaneSuggestionsEnabled"  -Value 1 -Type DWord -Force
        Set-ItemProperty -Path $cdmPath -Name "SubscribedContent-338389Enabled" -Value 1 -Type DWord -Force
    }

    # 6. Xbox Game Bar & Game DVR (sisi user)
    $dvrCuPath  = Join-Path $HiveRoot "Software\Microsoft\Windows\CurrentVersion\GameDVR"
    $gcsPath    = Join-Path $HiveRoot "System\GameConfigStore"
    if (-not (Test-Path $dvrCuPath)) { New-Item -Path $dvrCuPath -Force | Out-Null }
    if (-not (Test-Path $gcsPath))   { New-Item -Path $gcsPath   -Force | Out-Null }
    if ($DisableGameBarDvr) {
        Set-ItemProperty -Path $dvrCuPath -Name "AppCaptureEnabled" -Value 0 -Type DWord -Force
        Set-ItemProperty -Path $gcsPath   -Name "GameDVR_Enabled"   -Value 0 -Type DWord -Force
    } else {
        Set-ItemProperty -Path $dvrCuPath -Name "AppCaptureEnabled" -Value 1 -Type DWord -Force
        Set-ItemProperty -Path $gcsPath   -Name "GameDVR_Enabled"   -Value 1 -Type DWord -Force
    }
}

# ==============================================================================
# TERAPKAN 6 OPTIMASI KE HKLM + AKUN AKTIF + SELURUH AKUN LOKAL NON-BUILT-IN
# ==============================================================================
function Set-UtilityTweaks {
    param(
        [bool]$DisableAnimations,
        [bool]$HideTaskbarSearch,
        [bool]$DisableNewsWidgets,
        [bool]$DisableBingSearch,
        [bool]$DisableTipsAds,
        [bool]$DisableGameBarDvr,
        [bool]$OptimizeNetworkPrinters = $false,
        [bool]$PreventSleep = $false,
        [int]$DisplayTimeoutMinutes = 10,
        [switch]$RestartExplorer,
        [switch]$DryRun,
        [scriptblock]$Callback = $null
    )

    if ($DisplayTimeoutMinutes -lt 0) { $DisplayTimeoutMinutes = 10 }

    if ($DryRun) {
        Write-UtilLog "[SIMULASI] AnimasiOff=$DisableAnimations | SembunyiSearch=$HideTaskbarSearch | NewsOff=$DisableNewsWidgets | BingOff=$DisableBingSearch | TipsIklanOff=$DisableTipsAds | GameBarOff=$DisableGameBarDvr | PrinterNoSnmpBidi=$OptimizeNetworkPrinters | NeverSleep=$PreventSleep (Layar=${DisplayTimeoutMinutes}m)" "SIMULASI" $Callback
        return $true
    }

    try {
        # A. Kebijakan Level Mesin (HKLM) - berlaku langsung ke semua akun (Service & Operator)
        $feedsLm = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds"
        $dshLm   = "HKLM:\SOFTWARE\Policies\Microsoft\Dsh"
        if ($DisableNewsWidgets) {
            if (-not (Test-Path $feedsLm)) { New-Item -Path $feedsLm -Force | Out-Null }
            if (-not (Test-Path $dshLm))   { New-Item -Path $dshLm   -Force | Out-Null }
            Set-ItemProperty -Path $feedsLm -Name "EnableFeeds"           -Value 0 -Type DWord -Force
            Set-ItemProperty -Path $dshLm   -Name "AllowNewsAndInterests" -Value 0 -Type DWord -Force
        } else {
            if (Test-Path $feedsLm) { Remove-ItemProperty -Path $feedsLm -Name "EnableFeeds"           -ErrorAction SilentlyContinue }
            if (Test-Path $dshLm)   { Remove-ItemProperty -Path $dshLm   -Name "AllowNewsAndInterests" -ErrorAction SilentlyContinue }
        }

        $expLm = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer"
        if ($DisableBingSearch) {
            if (-not (Test-Path $expLm)) { New-Item -Path $expLm -Force | Out-Null }
            Set-ItemProperty -Path $expLm -Name "DisableSearchBoxSuggestions" -Value 1 -Type DWord -Force
        } else {
            if (Test-Path $expLm) { Remove-ItemProperty -Path $expLm -Name "DisableSearchBoxSuggestions" -ErrorAction SilentlyContinue }
        }

        $ccLm = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"
        if ($DisableTipsAds) {
            if (-not (Test-Path $ccLm)) { New-Item -Path $ccLm -Force | Out-Null }
            Set-ItemProperty -Path $ccLm -Name "DisableWindowsConsumerFeatures" -Value 1 -Type DWord -Force
            Set-ItemProperty -Path $ccLm -Name "DisableSoftLanding"             -Value 1 -Type DWord -Force
        } else {
            if (Test-Path $ccLm) {
                Remove-ItemProperty -Path $ccLm -Name "DisableWindowsConsumerFeatures" -ErrorAction SilentlyContinue
                Remove-ItemProperty -Path $ccLm -Name "DisableSoftLanding"             -ErrorAction SilentlyContinue
            }
        }

        $dvrLm = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR"
        if ($DisableGameBarDvr) {
            if (-not (Test-Path $dvrLm)) { New-Item -Path $dvrLm -Force | Out-Null }
            Set-ItemProperty -Path $dvrLm -Name "AllowGameDVR" -Value 0 -Type DWord -Force
        } else {
            if (Test-Path $dvrLm) { Remove-ItemProperty -Path $dvrLm -Name "AllowGameDVR" -ErrorAction SilentlyContinue }
        }

        # B. Terapkan ke akun yang sedang login (HKCU)
        Set-UtilityTweaksOnHive -HiveRoot "HKCU:" `
            -DisableAnimations:$DisableAnimations `
            -HideTaskbarSearch:$HideTaskbarSearch `
            -DisableNewsWidgets:$DisableNewsWidgets `
            -DisableBingSearch:$DisableBingSearch `
            -DisableTipsAds:$DisableTipsAds `
            -DisableGameBarDvr:$DisableGameBarDvr

        $syncedUsers = @($env:USERNAME)

        # C. Terapkan juga ke profil seluruh akun lokal non-built-in lainnya (misal Operator)
        $allLocal = Get-LocalUser -ErrorAction SilentlyContinue
        foreach ($u in $allLocal) {
            if ($u.Name -ieq $env:USERNAME) { continue }
            $sidStr = if ($null -ne $u.SID) { $u.SID.Value } else { "" }
            $isBuiltIn = ($sidStr -match "-(500|501|503|504)$" -or $u.Name -in @("Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount"))
            if ($isBuiltIn -or $sidStr -eq "") { continue }

            $loadedPath   = "Registry::HKEY_USERS\$sidStr"
            $tempMountKey = "HKU\WCH_UtilOp"
            $mountedTemp  = $false
            $hiveRoot     = ""

            try {
                if (Test-Path $loadedPath) {
                    $hiveRoot = $loadedPath
                } else {
                    $plKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sidStr"
                    if (Test-Path $plKey) {
                        $pDir = (Get-ItemProperty -Path $plKey -Name "ProfileImagePath" -ErrorAction SilentlyContinue).ProfileImagePath
                        $ntu  = if (-not [string]::IsNullOrWhiteSpace($pDir)) { Join-Path $pDir "NTUSER.DAT" } else { "" }
                        if ($ntu -ne "" -and (Test-Path $ntu)) {
                            $lp = Start-Process -FilePath "reg.exe" -ArgumentList @("load", $tempMountKey, "`"$ntu`"") -Wait -PassThru -WindowStyle Hidden
                            if ($lp.ExitCode -eq 0) {
                                $mountedTemp = $true
                                $hiveRoot = "Registry::HKEY_USERS\WCH_UtilOp"
                            }
                        }
                    }
                }

                if ($hiveRoot -ne "") {
                    Set-UtilityTweaksOnHive -HiveRoot $hiveRoot `
                        -DisableAnimations:$DisableAnimations `
                        -HideTaskbarSearch:$HideTaskbarSearch `
                        -DisableNewsWidgets:$DisableNewsWidgets `
                        -DisableBingSearch:$DisableBingSearch `
                        -DisableTipsAds:$DisableTipsAds `
                        -DisableGameBarDvr:$DisableGameBarDvr
                    $syncedUsers += $u.Name
                }
            } catch {
                Write-UtilLog "Peringatan sinkronisasi optimasi ke profil '$($u.Name)': $($_.Exception.Message)" "WARN" $Callback
            } finally {
                if ($mountedTemp) {
                    for ($try = 1; $try -le 3; $try++) {
                        [GC]::Collect()
                        [GC]::WaitForPendingFinalizers()
                        Start-Sleep -Milliseconds 300
                        $up = Start-Process -FilePath "reg.exe" -ArgumentList @("unload", $tempMountKey) -Wait -PassThru -WindowStyle Hidden
                        if ($up.ExitCode -eq 0) { break }
                    }
                }
            }
        }

        Write-UtilLog ("Optimasi berhasil diterapkan ke profil: {0}" -f ($syncedUsers -join ", ")) "OK" $Callback
        Write-UtilLog "Ringkasan: AnimasiOff=$DisableAnimations, SembunyiSearch=$HideTaskbarSearch, NewsOff=$DisableNewsWidgets, BingOff=$DisableBingSearch, TipsIklanOff=$DisableTipsAds, GameBarOff=$DisableGameBarDvr, PrinterNoSnmpBidi=$OptimizeNetworkPrinters" "OK" $Callback

        # D. Optimasi Printer Jaringan (SNMP Status Enabled & Enable Bidirectional Support)
        try {
            $tcpPortRoot = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports"
            $tcpUpdated  = 0
            $bidiUpdated = 0
            $targetSnmp  = if ($OptimizeNetworkPrinters) { 0 } else { 1 }
            $targetBidi  = (-not $OptimizeNetworkPrinters)

            if (Test-Path $tcpPortRoot) {
                $ports = @(Get-ChildItem -Path $tcpPortRoot -ErrorAction SilentlyContinue)
                foreach ($pt in $ports) {
                    $curSnmp = Get-UtilityRegValue -Path $pt.PSPath -Name "SNMP Enabled" -Default 0
                    if ([int]$curSnmp -ne $targetSnmp) {
                        Set-ItemProperty -Path $pt.PSPath -Name "SNMP Enabled" -Value $targetSnmp -Type DWord -Force -ErrorAction SilentlyContinue
                        if ($targetSnmp -eq 0) {
                            Set-ItemProperty -Path $pt.PSPath -Name "SNMP Index" -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
                        }
                        $tcpUpdated++
                    }
                }
            }

            $virtNames = @("Microsoft Print to PDF", "Microsoft XPS Document Writer", "Fax", "OneNote for Windows 10", "OneNote (Desktop)", "Send To OneNote 2016")
            $realPrinters = @(Get-CimInstance -ClassName Win32_Printer -ErrorAction SilentlyContinue | Where-Object { $virtNames -notcontains $_.Name })
            foreach ($pr in $realPrinters) {
                if ([bool]$pr.EnableBIDI -ne $targetBidi) {
                    try {
                        $pr | Set-CimInstance -Property @{ EnableBIDI = $targetBidi } -ErrorAction Stop
                        $bidiUpdated++
                    } catch {
                        # Fallback aman via Registry Attributes bitmask (PRINTER_ATTRIBUTE_ENABLE_BIDI = 0x800 / 2048)
                        $prKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers\$($pr.Name)"
                        if (Test-Path $prKey) {
                            $curAttr = [int](Get-UtilityRegValue -Path $prKey -Name "Attributes" -Default 0)
                            $newAttr = if ($targetBidi) { ($curAttr -bor 2048) } else { ($curAttr -band (-bnot 2048)) }
                            Set-ItemProperty -Path $prKey -Name "Attributes" -Value $newAttr -Type DWord -Force -ErrorAction SilentlyContinue
                            $bidiUpdated++
                        }
                    }
                }
            }

            if ($tcpUpdated -gt 0 -or $bidiUpdated -gt 0) {
                $spSvc = Get-Service -Name "Spooler" -ErrorAction SilentlyContinue
                if ($null -ne $spSvc -and $spSvc.Status -eq "Running") {
                    Restart-Service -Name "Spooler" -Force -ErrorAction SilentlyContinue
                }
                $modeLbl = if ($OptimizeNetworkPrinters) { "DIMATIKAN (anti macet/hang printer 9100)" } else { "DIKEMBALIKAN KE AKTIF (default)" }
                Write-UtilLog "Printer Jaringan: SNMP Status & Bidirectional Support $modeLbl ($tcpUpdated Port TCP/IP, $bidiUpdated Printer diperbarui + Spooler direstart)." "OK" $Callback
            }
        } catch {
            Write-UtilLog "Peringatan saat memperbarui pengaturan Printer SNMP/Bidirectional: $($_.Exception.Message)" "WARN" $Callback
        }

        # E. Pengaturan Daya: Anti-Sleep / Hibernate + USB Selective Suspend Off + Waktu Matikan Monitor
        try {
            if ($PreventSleep) {
                & powercfg.exe /change standby-timeout-ac 0 2>$null | Out-Null
                & powercfg.exe /change hibernate-timeout-ac 0 2>$null | Out-Null
                & powercfg.exe /change monitor-timeout-ac $DisplayTimeoutMinutes 2>$null | Out-Null
                # Matikan USB Selective Suspend (AC) agar printer USB & kabel alat lab tidak terputus daya saat idle
                & powercfg.exe /setacvalueindex SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 0 2>$null | Out-Null
                & powercfg.exe /setactive SCHEME_CURRENT 2>$null | Out-Null
                $monLbl = if ($DisplayTimeoutMinutes -eq 0) { "Never (selalu menyala)" } else { "$DisplayTimeoutMinutes menit" }
                Write-UtilLog "Pengaturan Daya: Sleep=Never, Hibernate=Never, USB Selective Suspend=Off (Print Server TCP & Alat Lab tetap hidup 100%), Matikan Monitor=$monLbl." "OK" $Callback
            } else {
                & powercfg.exe /change standby-timeout-ac 30 2>$null | Out-Null
                & powercfg.exe /change monitor-timeout-ac $DisplayTimeoutMinutes 2>$null | Out-Null
                & powercfg.exe /setacvalueindex SCHEME_CURRENT 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 1 2>$null | Out-Null
                & powercfg.exe /setactive SCHEME_CURRENT 2>$null | Out-Null
                Write-UtilLog "Pengaturan Daya dikembalikan ke default seimbang Windows (Sleep AC=30 menit, Matikan Monitor=$DisplayTimeoutMinutes menit)." "OK" $Callback
            }
        } catch {
            Write-UtilLog "Peringatan saat memperbarui pengaturan daya (powercfg): $($_.Exception.Message)" "WARN" $Callback
        }

        if ($RestartExplorer) {
            Write-UtilLog "Me-restart Windows Explorer agar perubahan Taskbar & Animasi langsung terlihat..." "INFO" $Callback
            try {
                Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 700
                if ($null -eq (Get-Process -Name explorer -ErrorAction SilentlyContinue)) {
                    Start-Process explorer.exe
                }
                Write-UtilLog "Windows Explorer berhasil direfresh." "OK" $Callback
            } catch {
                Write-UtilLog "Peringatan saat refresh Explorer: $($_.Exception.Message)" "WARN" $Callback
            }
        }

        return $true
    } catch {
        Write-UtilLog "Gagal menerapkan Optimasi Utility: $($_.Exception.Message)" "ERROR" $Callback
        return $false
    }
}
