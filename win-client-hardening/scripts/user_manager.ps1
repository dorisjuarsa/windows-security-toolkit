<#
.SYNOPSIS
    Modul Manajemen User Lokal Windows 10/11 (Pro & Home) - Role Service & Operator.
.DESCRIPTION
    Mengelola akun lokal kantor dengan 2 Role resmi:
      - Service  : Hak penuh Administrator Windows (tim IT / teknisi)
      - Operator : Standard User dengan pembatasan kebijakan Operator (karyawan harian)

    PAGAR PENGAMAN ANTI-LOCKOUT:
      1. Akun bawaan sistem Windows (Administrator built-in, Guest, DefaultAccount, WDAGUtilityAccount)
         disembunyikan rapat dari tampilan GUI (-ExcludeBuiltIn) dan dilindungi dari ubah/hapus.
      2. Melarang menghapus, menonaktifkan, atau menurunkan hak akun yang sedang login.
      3. Melarang menghapus, menonaktifkan, atau menurunkan akun Service aktif terakhir.
      4. Semua aksi dicatat di logs\user_mgmt_YYYYMMDD.log (password tidak pernah dicatat!).
#>

$script:UserMgrRoot = Split-Path -Parent $PSScriptRoot
$script:UserLogsDir = Join-Path $script:UserMgrRoot "logs"

if (-not (Test-Path $script:UserLogsDir)) {
    New-Item -Path $script:UserLogsDir -ItemType Directory -Force | Out-Null
}

function Write-UserMgrLog {
    param(
        [string]$Message,
        [ValidateSet("INFO", "OK", "WARN", "ERROR")]
        [string]$Level = "INFO",
        [scriptblock]$Callback = $null
    )

    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $day = Get-Date -Format "yyyyMMdd"
    $logFile = Join-Path $script:UserLogsDir ("user_mgmt_{0}.log" -f $day)
    $line = "[$ts] [$Level] [USER] $Message"

    try {
        [System.IO.File]::AppendAllText($logFile, $line + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
    } catch {}

    if ($null -ne $Callback) {
        & $Callback "[USER] $Message" $Level
    }
}

function Get-UserMgrGroupNameBySid {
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

function Resolve-StandardRoleName {
    param([string]$RawRole)
    if ($RawRole -ieq "Service" -or $RawRole -ieq "Administrator") {
        return "Service"
    }
    return "Operator"
}

function Get-LocalUsersDetailed {
    param(
        [switch]$ExcludeBuiltIn
    )

    $list = @()
    $adminGrp = Get-UserMgrGroupNameBySid -SidString "S-1-5-32-544"
    $adminMembers = @()
    try {
        $adminMembers = @(Get-LocalGroupMember -Group $adminGrp -ErrorAction Stop | ForEach-Object { $_.Name })
    } catch {}

    $users = Get-LocalUser -ErrorAction SilentlyContinue
    foreach ($u in $users) {
        $isAdm = $false
        foreach ($am in $adminMembers) {
            if ($am -match "(^|\\)$([regex]::Escape($u.Name))$") { $isAdm = $true; break }
        }
        $sidStr = ""
        if ($null -ne $u.SID) { $sidStr = $u.SID.Value }
        $isBuiltIn = ($sidStr -match "-(500|501|503|504)$" -or $u.Name -in @("Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount"))

        if ($ExcludeBuiltIn -and $isBuiltIn) {
            continue
        }

        $isCurr = ($u.Name -ieq $env:USERNAME)
        $notes = @()
        if ($isCurr)    { $notes += "Sedang Login" }
        if ($isBuiltIn) { $notes += "Bawaan Windows" }
        if ($notes.Count -eq 0) {
            if ($isAdm) { $notes += "Akun Service IT" } else { $notes += "Akun Operator Kantor" }
        }

        $list += New-Object PSObject -Property @{
            Name          = $u.Name
            FullName      = if ($null -ne $u.FullName) { $u.FullName } else { "" }
            Enabled       = [bool]$u.Enabled
            StatusLabel   = if ($u.Enabled) { "Aktif" } else { "Nonaktif" }
            Description   = if ($null -ne $u.Description) { $u.Description } else { "" }
            IsAdmin       = $isAdm
            Role          = if ($isAdm) { "Service" } else { "Operator" }
            IsCurrentUser = $isCurr
            IsBuiltIn     = $isBuiltIn
            Notes         = ($notes -join ", ")
            SID           = $sidStr
        }
    }
    return $list
}

function Get-ActiveServiceAccountCount {
    $all = Get-LocalUsersDetailed -ExcludeBuiltIn
    return @($all | Where-Object { $_.IsAdmin -eq $true -and $_.Enabled -eq $true }).Count
}

function New-ManagedLocalUser {
    param(
        [Parameter(Mandatory = $true)][string]$Username,
        [Parameter(Mandatory = $true)][securestring]$Password,
        [string]$FullName = "",
        [string]$Description = "Akun kantor (WinClientHardening)",
        [ValidateSet("Service", "Operator", "Administrator", "Standard User")]
        [string]$Role = "Operator",
        [bool]$PasswordNeverExpires = $true,
        [scriptblock]$Callback = $null
    )

    $uname = $Username.Trim()
    $normRole = Resolve-StandardRoleName -RawRole $Role

    if ($uname -eq "" -or $uname -match '[\\/\[\]:;|=,+*?<>"]') {
        return New-Object PSObject -Property @{ Success = $false; Message = "Username tidak valid (mengandung karakter terlarang atau kosong)." }
    }
    if ($null -ne (Get-LocalUser -Name $uname -ErrorAction SilentlyContinue)) {
        return New-Object PSObject -Property @{ Success = $false; Message = "Akun '$uname' sudah ada di sistem." }
    }

    try {
        $safeDesc = $Description.Trim()
        if ($safeDesc.Length -gt 48) { $safeDesc = $safeDesc.Substring(0, 48).Trim() }
        $params = @{
            Name                 = $uname
            Password             = $Password
            FullName             = $FullName.Trim()
            Description          = $safeDesc
            PasswordNeverExpires = $PasswordNeverExpires
        }
        New-LocalUser @params -ErrorAction Stop | Out-Null

        $usersGrp = Get-UserMgrGroupNameBySid -SidString "S-1-5-32-545"
        $adminGrp = Get-UserMgrGroupNameBySid -SidString "S-1-5-32-544"

        Add-LocalGroupMember -Group $usersGrp -Member $uname -ErrorAction SilentlyContinue
        if ($normRole -eq "Service") {
            Add-LocalGroupMember -Group $adminGrp -Member $uname -ErrorAction Stop
        }

        Write-UserMgrLog "Akun baru '$uname' (Role: $normRole) berhasil dibuat." "OK" $Callback
        return New-Object PSObject -Property @{ Success = $true; Role = $normRole; Message = "Akun '$uname' (Role: $normRole) berhasil dibuat." }
    } catch {
        Write-UserMgrLog "Gagal membuat akun '$uname': $($_.Exception.Message)" "ERROR" $Callback
        return New-Object PSObject -Property @{ Success = $false; Message = $_.Exception.Message }
    }
}

function Rename-ManagedLocalUser {
    param(
        [Parameter(Mandatory = $true)][string]$CurrentUsername,
        [string]$NewUsername = "",
        [string]$NewFullName = $null,
        [scriptblock]$Callback = $null
    )

    $all = Get-LocalUsersDetailed
    $target = $all | Where-Object { $_.Name -ieq $CurrentUsername } | Select-Object -First 1
    if ($null -eq $target) {
        return New-Object PSObject -Property @{ Success = $false; Message = "Akun '$CurrentUsername' tidak ditemukan." }
    }

    try {
        $activeName = $target.Name

        if ($null -ne $NewFullName) {
            Set-LocalUser -Name $activeName -FullName $NewFullName.Trim() -ErrorAction Stop
            Write-UserMgrLog "Nama tampilan (FullName) akun '$activeName' diubah menjadi '$($NewFullName.Trim())'." "OK" $Callback
        }

        $newU = $NewUsername.Trim()
        if ($newU -ne "" -and ($newU -ine $activeName)) {
            if ($target.IsBuiltIn) {
                return New-Object PSObject -Property @{ Success = $false; Message = "DITOLAK: Akun bawaan sistem Windows ('$activeName') dilindungi dari rename username." }
            }
            if ($newU -match '[\\/\[\]:;|=,+*?<>"]') {
                return New-Object PSObject -Property @{ Success = $false; Message = "Username baru mengandung karakter terlarang." }
            }
            if ($null -ne (Get-LocalUser -Name $newU -ErrorAction SilentlyContinue)) {
                return New-Object PSObject -Property @{ Success = $false; Message = "Username '$newU' sudah dipakai akun lain." }
            }

            Rename-LocalUser -Name $activeName -NewName $newU -ErrorAction Stop
            Write-UserMgrLog "Username '$activeName' berhasil di-rename menjadi '$newU' (folder C:\Users lama tetap utuh)." "OK" $Callback
            $activeName = $newU
        }

        return New-Object PSObject -Property @{ Success = $true; Message = "Perubahan nama akun '$activeName' berhasil disimpan." }
    } catch {
        Write-UserMgrLog "Gagal mengubah nama akun '$CurrentUsername': $($_.Exception.Message)" "ERROR" $Callback
        return New-Object PSObject -Property @{ Success = $false; Message = $_.Exception.Message }
    }
}

function Set-ManagedLocalUserRole {
    param(
        [Parameter(Mandatory = $true)][string]$Username,
        [Parameter(Mandatory = $true)]
        [ValidateSet("Service", "Operator", "Administrator", "Standard User")]
        [string]$NewRole,
        [scriptblock]$Callback = $null
    )

    $all = Get-LocalUsersDetailed
    $target = $all | Where-Object { $_.Name -ieq $Username } | Select-Object -First 1
    if ($null -eq $target) {
        return New-Object PSObject -Property @{ Success = $false; Message = "Akun '$Username' tidak ditemukan." }
    }

    $normRole = Resolve-StandardRoleName -RawRole $NewRole
    $adminGrp = Get-UserMgrGroupNameBySid -SidString "S-1-5-32-544"
    $usersGrp = Get-UserMgrGroupNameBySid -SidString "S-1-5-32-545"

    if ($normRole -eq "Operator") {
        if ($target.IsCurrentUser) {
            return New-Object PSObject -Property @{ Success = $false; Message = "DITOLAK (Anti-Lockout): Tidak boleh menurunkan hak akun yang sedang Anda pakai login!" }
        }
        if ($target.IsBuiltIn) {
            return New-Object PSObject -Property @{ Success = $false; Message = "DITOLAK: Peran akun bawaan sistem '$($target.Name)' tidak boleh diubah." }
        }
        if ($target.IsAdmin -and $target.Enabled -and (Get-ActiveServiceAccountCount) -le 1) {
            return New-Object PSObject -Property @{ Success = $false; Message = "DITOLAK (Anti-Lockout): '$($target.Name)' adalah satu-satunya akun Service aktif!" }
        }

        try {
            if ($target.IsAdmin) {
                Remove-LocalGroupMember -Group $adminGrp -Member $target.Name -ErrorAction Stop
            }
            Add-LocalGroupMember -Group $usersGrp -Member $target.Name -ErrorAction SilentlyContinue
            Write-UserMgrLog "Role akun '$($target.Name)' diubah menjadi Operator." "OK" $Callback
            return New-Object PSObject -Property @{ Success = $true; Role = "Operator"; Message = "Akun '$($target.Name)' kini ber-Role Operator." }
        } catch {
            Write-UserMgrLog "Gagal mengubah peran '$($target.Name)': $($_.Exception.Message)" "ERROR" $Callback
            return New-Object PSObject -Property @{ Success = $false; Message = $_.Exception.Message }
        }
    } else {
        try {
            if (-not $target.IsAdmin) {
                Add-LocalGroupMember -Group $adminGrp -Member $target.Name -ErrorAction Stop
            }
            Write-UserMgrLog "Role akun '$($target.Name)' diubah menjadi Service (Administrator penuh)." "OK" $Callback
            return New-Object PSObject -Property @{ Success = $true; Role = "Service"; Message = "Akun '$($target.Name)' kini ber-Role Service (Administrator penuh)." }
        } catch {
            Write-UserMgrLog "Gagal menaikkan peran '$($target.Name)': $($_.Exception.Message)" "ERROR" $Callback
            return New-Object PSObject -Property @{ Success = $false; Message = $_.Exception.Message }
        }
    }
}

function Set-ManagedLocalUserPassword {
    param(
        [Parameter(Mandatory = $true)][string]$Username,
        [Parameter(Mandatory = $true)][securestring]$NewPassword,
        [scriptblock]$Callback = $null
    )

    try {
        Set-LocalUser -Name $Username -Password $NewPassword -ErrorAction Stop
        Write-UserMgrLog "Password akun '$Username' berhasil diperbarui." "OK" $Callback
        return New-Object PSObject -Property @{ Success = $true; Message = "Password akun '$Username' berhasil diubah." }
    } catch {
        Write-UserMgrLog "Gagal mengubah password '$Username': $($_.Exception.Message)" "ERROR" $Callback
        return New-Object PSObject -Property @{ Success = $false; Message = $_.Exception.Message }
    }
}

function Set-ManagedLocalUserEnabled {
    param(
        [Parameter(Mandatory = $true)][string]$Username,
        [Parameter(Mandatory = $true)][bool]$Enable,
        [scriptblock]$Callback = $null
    )

    $all = Get-LocalUsersDetailed
    $target = $all | Where-Object { $_.Name -ieq $Username } | Select-Object -First 1
    if ($null -eq $target) {
        return New-Object PSObject -Property @{ Success = $false; Message = "Akun '$Username' tidak ditemukan." }
    }

    if (-not $Enable) {
        if ($target.IsCurrentUser) {
            return New-Object PSObject -Property @{ Success = $false; Message = "DITOLAK (Anti-Lockout): Tidak boleh menonaktifkan akun yang sedang dipakai login!" }
        }
        if ($target.IsBuiltIn) {
            return New-Object PSObject -Property @{ Success = $false; Message = "DITOLAK: Akun bawaan sistem '$($target.Name)' dilindungi." }
        }
        if ($target.IsAdmin -and $target.Enabled -and (Get-ActiveServiceAccountCount) -le 1) {
            return New-Object PSObject -Property @{ Success = $false; Message = "DITOLAK (Anti-Lockout): Tidak boleh menonaktifkan akun Service aktif terakhir!" }
        }
    }

    try {
        if ($Enable) {
            Enable-LocalUser -Name $target.Name -ErrorAction Stop
            Write-UserMgrLog "Akun '$($target.Name)' DIAKTIFKAN." "OK" $Callback
            return New-Object PSObject -Property @{ Success = $true; Message = "Akun '$($target.Name)' berhasil diaktifkan." }
        } else {
            Disable-LocalUser -Name $target.Name -ErrorAction Stop
            Write-UserMgrLog "Akun '$($target.Name)' DINONAKTIFKAN." "OK" $Callback
            return New-Object PSObject -Property @{ Success = $true; Message = "Akun '$($target.Name)' berhasil dinonaktifkan." }
        }
    } catch {
        Write-UserMgrLog "Gagal mengubah status aktif '$($target.Name)': $($_.Exception.Message)" "ERROR" $Callback
        return New-Object PSObject -Property @{ Success = $false; Message = $_.Exception.Message }
    }
}

function Remove-ManagedLocalUser {
    param(
        [Parameter(Mandatory = $true)][string]$Username,
        [switch]$RemoveProfile,
        [scriptblock]$Callback = $null
    )

    $all = Get-LocalUsersDetailed
    $target = $all | Where-Object { $_.Name -ieq $Username } | Select-Object -First 1
    if ($null -eq $target) {
        return New-Object PSObject -Property @{ Success = $false; Message = "Akun '$Username' tidak ditemukan." }
    }

    if ($target.IsCurrentUser) {
        return New-Object PSObject -Property @{ Success = $false; Message = "DITOLAK (Anti-Lockout): Tidak boleh menghapus akun yang sedang dipakai login!" }
    }
    if ($target.IsBuiltIn) {
        return New-Object PSObject -Property @{ Success = $false; Message = "DITOLAK: Akun bawaan sistem Windows ('$($target.Name)') tidak boleh dihapus." }
    }
    if ($target.IsAdmin -and $target.Enabled -and (Get-ActiveServiceAccountCount) -le 1) {
        return New-Object PSObject -Property @{ Success = $false; Message = "DITOLAK (Anti-Lockout): Tidak boleh menghapus akun Service aktif terakhir!" }
    }

    try {
        $profileMsg = "folder profil C:\Users tidak dihapus"
        if ($RemoveProfile -and $target.SID -ne "") {
            try {
                $profObj = Get-CimInstance -ClassName Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq $target.SID -and -not $_.Loaded } | Select-Object -First 1
                if ($null -ne $profObj) {
                    $profObj | Remove-CimInstance -ErrorAction Stop
                    $profileMsg = "folder profil C:\Users ikut dibersihkan"
                    Write-UserMgrLog "Folder profil milik '$($target.Name)' ($($profObj.LocalPath)) berhasil dibersihkan." "OK" $Callback
                } else {
                    $profileMsg = "profil belum dibuat atau sedang dimuat"
                }
            } catch {
                $profileMsg = "peringatan hapus profil: $($_.Exception.Message)"
                Write-UserMgrLog "Peringatan saat menghapus profil '$($target.Name)': $($_.Exception.Message)" "WARN" $Callback
            }
        }

        Remove-LocalUser -Name $target.Name -ErrorAction Stop
        Write-UserMgrLog "Akun lokal '$($target.Name)' berhasil dihapus ($profileMsg)." "OK" $Callback
        return New-Object PSObject -Property @{ Success = $true; Message = "Akun '$($target.Name)' berhasil dihapus ($profileMsg)." }
    } catch {
        Write-UserMgrLog "Gagal menghapus akun '$($target.Name)': $($_.Exception.Message)" "ERROR" $Callback
        return New-Object PSObject -Property @{ Success = $false; Message = $_.Exception.Message }
    }
}
