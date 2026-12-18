<#
.SYNOPSIS
    Modul Kontrol USB Storage (Enable / ReadOnly / Disable) untuk Windows 10/11 (Pro & Home).
.DESCRIPTION
    Mengatur kebijakan penyimpanan eksternal USB (flashdisk & harddisk eksternal) melalui Registry:
      1. HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR (berfungsi di Windows Home & Pro)
      2. HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies (mode ReadOnly untuk Home & Pro)
      3. HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices (kebijakan standar GPO)

    CATATAN PENTING UNTUK TEKNISI:
      - Pengaturan ini HANYA memengaruhi media penyimpanan USB (USB Mass Storage / flashdisk / HDD eksternal).
      - Keyboard USB, mouse USB, printer USB, dan barcode scanner USB tetap berfungsi normal.
      - Aman diuji di VirtualBox.
.EXAMPLE
    .\usb_control.ps1 -Action Disable
    .\usb_control.ps1 -Action ReadOnly
    .\usb_control.ps1 -Action Enable
    .\usb_control.ps1 -Action Status
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet("Disable", "ReadOnly", "Enable", "Status")]
    [string]$Action = "Status",

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

# ==============================================================================
# KONSTANTA REGISTRY USB STORAGE
# ==============================================================================
$script:UsbStorPath        = "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR"
$script:StoragePolicyPath  = "HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"
$script:RemovableBasePath  = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
$script:RemovableDiskGuid  = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
$script:RemovableDiskPath  = Join-Path $script:RemovableBasePath $script:RemovableDiskGuid
# GUID resmi Windows Portable Devices (WPD / MTP / PTP - transfer file HP Android/iPhone via kabel USB)
$script:WpdMobileGuids     = @(
    "{6AC27878-A6FA-4155-BA85-F98F491D4F33}",
    "{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}"
)

# ==============================================================================
# FUNGSI BANTU LOGGING INTERNAL
# ==============================================================================
function Write-UsbLog {
    param(
        [string]$Message,
        [ValidateSet("INFO", "OK", "WARN", "ERROR", "SIMULASI")]
        [string]$Level = "INFO",
        [scriptblock]$LogCallback = $null
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $lvlTag    = $Level.PadRight(8)
    $line      = "[$timestamp] [$lvlTag] [USB   ] $Message"

    if ($null -ne $LogCallback) {
        & $LogCallback "[USB   ] $Message" $Level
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
# FUNGSI CEK HAK AKSES ADMINISTRATOR
# ==============================================================================
function Test-UsbIsAdmin {
    try {
        $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

# ==============================================================================
# FUNGSI CEK STATUS USB STORAGE SAAT INI
# ==============================================================================
function Get-UsbStorageStatus {
    <#
    .SYNOPSIS
        Membaca status kebijakan USB Storage saat ini dari Registry.
    #>
    $usbStorStart = $null
    $writeProtect = 0
    $denyRead     = 0
    $denyWrite    = 0

    if (Test-Path $script:UsbStorPath) {
        $prop = Get-ItemProperty -Path $script:UsbStorPath -Name "Start" -ErrorAction SilentlyContinue
        if ($null -ne $prop) {
            $usbStorStart = [int]$prop.Start
        }
    }

    if (Test-Path $script:StoragePolicyPath) {
        $propWp = Get-ItemProperty -Path $script:StoragePolicyPath -Name "WriteProtect" -ErrorAction SilentlyContinue
        if ($null -ne $propWp -and $null -ne $propWp.WriteProtect) {
            $writeProtect = [int]$propWp.WriteProtect
        }
    }

    if (Test-Path $script:RemovableDiskPath) {
        $propRem = Get-ItemProperty -Path $script:RemovableDiskPath -ErrorAction SilentlyContinue
        if ($null -ne $propRem) {
            if ($null -ne $propRem.Deny_Read)  { $denyRead  = [int]$propRem.Deny_Read }
            if ($null -ne $propRem.Deny_Write) { $denyWrite = [int]$propRem.Deny_Write }
        }
    }

    # Menentukan ringkasan status yang mudah dibaca teknisi
    $mode = "Enable"
    $label = "Aktif (Diizinkan Penuh)"

    if ($usbStorStart -eq 4 -or ($denyRead -eq 1 -and $denyWrite -eq 1)) {
        $mode  = "Disable"
        $label = "Diblokir Total (Disabled)"
    } elseif ($writeProtect -eq 1 -or $denyWrite -eq 1) {
        $mode  = "ReadOnly"
        $label = "Hanya Baca (Read-Only / Anti Copy Keluar)"
    }

    return New-Object PSObject -Property @{
        Mode          = $mode
        Label         = $label
        UsbStorStart  = $usbStorStart
        WriteProtect  = $writeProtect
        DenyRead      = $denyRead
        DenyWrite     = $denyWrite
    }
}

# ==============================================================================
# FUNGSI UTAMA TERAPKAN KEBIJAKAN USB STORAGE
# ==============================================================================
function Set-UsbStoragePolicy {
    <#
    .SYNOPSIS
        Mengubah kebijakan USB Storage ke mode Disable, ReadOnly, atau Enable.
    #>
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet("Disable", "ReadOnly", "Enable")]
        [string]$Mode,

        [Parameter(Mandatory = $false)]
        [bool]$BlockMobileMtp = $true,

        [Parameter(Mandatory = $false)]
        [switch]$DryRun,

        [Parameter(Mandatory = $false)]
        [scriptblock]$LogCallback = $null
    )

    if (-not $DryRun -and -not (Test-UsbIsAdmin)) {
        Write-UsbLog "Gagal: Diperlukan hak akses Administrator untuk mengubah kebijakan USB." "ERROR" $LogCallback
        return $false
    }

    try {
        switch ($Mode) {
            "Disable" {
                Write-UsbLog "Menerapkan mode USB Storage: DISABLE (Blokir flashdisk & HDD eksternal)..." "INFO" $LogCallback

                if ($DryRun) {
                    Write-UsbLog "[SIMULASI] Set $script:UsbStorPath\Start = 4 (Disabled)" "SIMULASI" $LogCallback
                    Write-UsbLog "[SIMULASI] Set $script:RemovableDiskPath Deny_Read = 1, Deny_Write = 1" "SIMULASI" $LogCallback
                    if ($BlockMobileMtp) {
                        Write-UsbLog "[SIMULASI] Blokir transfer file HP via kabel USB (WPD/MTP Deny_Read=1, Deny_Write=1; charging tetap bisa)" "SIMULASI" $LogCallback
                    }
                    return $true
                }

                # 1. Nonaktifkan driver layanan USBSTOR (efektif di Windows Home & Pro)
                if (-not (Test-Path $script:UsbStorPath)) {
                    New-Item -Path $script:UsbStorPath -Force | Out-Null
                }
                Set-ItemProperty -Path $script:UsbStorPath -Name "Start" -Value 4 -Type DWord -Force

                # 2. Terapkan policy RemovableStorageDevices (tambahan pengamanan GPO)
                if (-not (Test-Path $script:RemovableDiskPath)) {
                    New-Item -Path $script:RemovableDiskPath -Force | Out-Null
                }
                Set-ItemProperty -Path $script:RemovableDiskPath -Name "Deny_Read"  -Value 1 -Type DWord -Force
                Set-ItemProperty -Path $script:RemovableDiskPath -Name "Deny_Write" -Value 1 -Type DWord -Force

                # 3. Blokir transfer file ke/dari HP Android/iPhone (WPD/MTP) - charging USB tetap normal
                if ($BlockMobileMtp) {
                    foreach ($wpdGuid in $script:WpdMobileGuids) {
                        $wpdPath = Join-Path $script:RemovableBasePath $wpdGuid
                        if (-not (Test-Path $wpdPath)) { New-Item -Path $wpdPath -Force | Out-Null }
                        Set-ItemProperty -Path $wpdPath -Name "Deny_Read"  -Value 1 -Type DWord -Force
                        Set-ItemProperty -Path $wpdPath -Name "Deny_Write" -Value 1 -Type DWord -Force
                    }
                    Write-UsbLog "Transfer file HP via kabel USB (WPD/MTP) ikut diblokir (charging tetap normal)." "OK" $LogCallback
                }

                # 4. Bersihkan WriteProtect agar tidak bentrok dengan mode Disable
                if (Test-Path $script:StoragePolicyPath) {
                    Remove-ItemProperty -Path $script:StoragePolicyPath -Name "WriteProtect" -ErrorAction SilentlyContinue
                }

                Write-UsbLog "USB Storage BERHASIL DIBLOKIR (Keyboard/Mouse/Printer USB tetap aman)." "OK" $LogCallback
                Write-UsbLog "Catatan: Jika flashdisk sedang tercolok, cabut lalu colok ulang atau restart agar efek berlaku penuh." "INFO" $LogCallback
                return $true
            }

            "ReadOnly" {
                Write-UsbLog "Menerapkan mode USB Storage: READ-ONLY (Bisa baca, blokir copy keluar data)..." "INFO" $LogCallback

                if ($DryRun) {
                    Write-UsbLog "[SIMULASI] Set $script:UsbStorPath\Start = 3 (Manual/Aktif)" "SIMULASI" $LogCallback
                    Write-UsbLog "[SIMULASI] Set $script:StoragePolicyPath\WriteProtect = 1" "SIMULASI" $LogCallback
                    Write-UsbLog "[SIMULASI] Set $script:RemovableDiskPath Deny_Write = 1, Deny_Read = 0" "SIMULASI" $LogCallback
                    return $true
                }

                # 1. Pastikan driver USBSTOR aktif (Manual = 3) agar media tetap terbaca
                if (-not (Test-Path $script:UsbStorPath)) {
                    New-Item -Path $script:UsbStorPath -Force | Out-Null
                }
                Set-ItemProperty -Path $script:UsbStorPath -Name "Start" -Value 3 -Type DWord -Force

                # 2. Aktifkan WriteProtect tingkat kernel (berfungsi di Windows Home & Pro)
                if (-not (Test-Path $script:StoragePolicyPath)) {
                    New-Item -Path $script:StoragePolicyPath -Force | Out-Null
                }
                Set-ItemProperty -Path $script:StoragePolicyPath -Name "WriteProtect" -Value 1 -Type DWord -Force

                # 3. Terapkan policy Deny_Write saja pada RemovableStorageDevices (& WPD/MTP jika aktif)
                if (-not (Test-Path $script:RemovableDiskPath)) {
                    New-Item -Path $script:RemovableDiskPath -Force | Out-Null
                }
                Set-ItemProperty -Path $script:RemovableDiskPath -Name "Deny_Read"  -Value 0 -Type DWord -Force
                Set-ItemProperty -Path $script:RemovableDiskPath -Name "Deny_Write" -Value 1 -Type DWord -Force

                if ($BlockMobileMtp) {
                    foreach ($wpdGuid in $script:WpdMobileGuids) {
                        $wpdPath = Join-Path $script:RemovableBasePath $wpdGuid
                        if (-not (Test-Path $wpdPath)) { New-Item -Path $wpdPath -Force | Out-Null }
                        Set-ItemProperty -Path $wpdPath -Name "Deny_Read"  -Value 0 -Type DWord -Force
                        Set-ItemProperty -Path $wpdPath -Name "Deny_Write" -Value 1 -Type DWord -Force
                    }
                }

                Write-UsbLog "USB Storage BERHASIL diatur ke mode READ-ONLY." "OK" $LogCallback
                Write-UsbLog "Catatan: Cabut & colok ulang flashdisk yang sedang terpasang agar proteksi tulis aktif." "INFO" $LogCallback
                return $true
            }

            "Enable" {
                Write-UsbLog "Mengembalikan mode USB Storage: ENABLE (Aktif normal / Default Windows)..." "INFO" $LogCallback

                if ($DryRun) {
                    Write-UsbLog "[SIMULASI] Set $script:UsbStorPath\Start = 3 (Manual/Default)" "SIMULASI" $LogCallback
                    Write-UsbLog "[SIMULASI] Hapus $script:StoragePolicyPath\WriteProtect" "SIMULASI" $LogCallback
                    Write-UsbLog "[SIMULASI] Hapus policy $script:RemovableDiskPath" "SIMULASI" $LogCallback
                    return $true
                }

                # 1. Kembalikan driver USBSTOR ke default Windows (Start = 3 / Manual)
                if (-not (Test-Path $script:UsbStorPath)) {
                    New-Item -Path $script:UsbStorPath -Force | Out-Null
                }
                Set-ItemProperty -Path $script:UsbStorPath -Name "Start" -Value 3 -Type DWord -Force

                # 2. Hapus proteksi WriteProtect jika ada
                if (Test-Path $script:StoragePolicyPath) {
                    Remove-ItemProperty -Path $script:StoragePolicyPath -Name "WriteProtect" -ErrorAction SilentlyContinue
                }

                # 3. Hapus kebijakan RemovableStorageDevices & WPD/MTP yang dibuat toolkit
                if (Test-Path $script:RemovableDiskPath) {
                    Remove-Item -Path $script:RemovableDiskPath -Recurse -Force -ErrorAction SilentlyContinue
                }
                foreach ($wpdGuid in $script:WpdMobileGuids) {
                    $wpdPath = Join-Path $script:RemovableBasePath $wpdGuid
                    if (Test-Path $wpdPath) {
                        Remove-Item -Path $wpdPath -Recurse -Force -ErrorAction SilentlyContinue
                    }
                }

                Write-UsbLog "USB Storage & transfer file HP (WPD/MTP) BERHASIL DIAKTIFKAN KEMBALI (Default Windows)." "OK" $LogCallback
                return $true
            }
        }
    } catch {
        Write-UsbLog "Terjadi kesalahan saat mengatur USB Storage: $($_.Exception.Message)" "ERROR" $LogCallback
        return $false
    }
}

# ==============================================================================
# EKSEKUSI LANGSUNG JIKA DIJALANKAN SEBAGAI SKRIP MANDIRI (BUKAN DOT-SOURCED)
# ==============================================================================
if ($MyInvocation.InvocationName -ne '.') {
    if ($Action -eq "Status") {
        $status = Get-UsbStorageStatus
        Write-UsbLog "Status USB Storage saat ini: $($status.Label) [USBSTOR Start=$($status.UsbStorStart), WriteProtect=$($status.WriteProtect), DenyRead=$($status.DenyRead), DenyWrite=$($status.DenyWrite)]" "INFO"
    } else {
        $ok = Set-UsbStoragePolicy -Mode $Action -DryRun:$DryRun
        if (-not $ok) {
            exit 1
        }
    }
}
