<#
.SYNOPSIS
    Modul Deteksi Versi Terbaru & Changelog dari GitHub Public Repo (Windows PowerShell 5.1).
.DESCRIPTION
    Mengecek ketersediaan versi terbaru dengan mengambil file kecil 'version.json' dari
    GitHub Public Repo (tanpa membutuhkan git di PC client, timeout cepat 3 detik, TLS 1.2).
    Tidak pernah menimpa file otomatis demi keamanan supply-chain: hanya memberi tahu teknisi,
    menampilkan ringkasan Changelog langsung di GUI, dan menyediakan link unduh ZIP manual.
#>

$script:UpdToolkitRoot    = Split-Path -Parent $PSScriptRoot
$script:UpdLocalVerPath   = Join-Path $script:UpdToolkitRoot "version.json"
$script:UpdDefaultRawUrl  = "https://raw.githubusercontent.com/dorisjuarsa/windows-security-toolkit/main/win-client-hardening/version.json"
$script:UpdDefaultZipUrl  = "https://github.com/dorisjuarsa/windows-security-toolkit/archive/refs/heads/main.zip"
$script:UpdDefaultRepoUrl = "https://github.com/dorisjuarsa/windows-security-toolkit"
$script:UpdDefaultLogUrl  = "https://github.com/dorisjuarsa/windows-security-toolkit/blob/main/win-client-hardening/CHANGELOG.md"

function Get-LocalToolkitVersionInfo {
    $fallback = [PSCustomObject]@{
        version          = "2.2.0"
        released_at      = ""
        repo_url         = $script:UpdDefaultRepoUrl
        download_zip_url = $script:UpdDefaultZipUrl
        changelog_url    = $script:UpdDefaultLogUrl
        highlights       = @()
    }

    if (Test-Path $script:UpdLocalVerPath) {
        try {
            $raw = [System.IO.File]::ReadAllText($script:UpdLocalVerPath, [System.Text.Encoding]::UTF8)
            $obj = $raw | ConvertFrom-Json
            if ($null -ne $obj -and -not [string]::IsNullOrWhiteSpace([string]$obj.version)) {
                return $obj
            }
        } catch {}
    }

    # Fallback ke config.json jika version.json lokal belum ada
    $cfgPath = Join-Path $script:UpdToolkitRoot "config.json"
    if (Test-Path $cfgPath) {
        try {
            $rawCfg = [System.IO.File]::ReadAllText($cfgPath, [System.Text.Encoding]::UTF8)
            $cfgObj = $rawCfg | ConvertFrom-Json
            if ($null -ne $cfgObj.metadata -and -not [string]::IsNullOrWhiteSpace([string]$cfgObj.metadata.version)) {
                $fallback.version = [string]$cfgObj.metadata.version
            }
        } catch {}
    }
    return $fallback
}

function Compare-ToolkitSemVer {
    param(
        [string]$RemoteVer,
        [string]$LocalVer
    )
    try {
        $rClean = ($RemoteVer -replace "[^0-9\.]", "").Trim(".")
        $lClean = ($LocalVer  -replace "[^0-9\.]", "").Trim(".")
        $rv = New-Object System.Version($rClean)
        $lv = New-Object System.Version($lClean)
        return $rv.CompareTo($lv)
    } catch {
        if ($RemoteVer -ne $LocalVer) { return 1 }
        return 0
    }
}

function Test-ToolkitUpdateAvailable {
    param(
        [int]$TimeoutSec = 3
    )

    $localInfo = Get-LocalToolkitVersionInfo
    $localVer  = [string]$localInfo.version
    $rawUrl    = $script:UpdDefaultRawUrl

    try {
        # Wajib di Windows PowerShell 5.1 agar koneksi HTTPS GitHub memakai TLS 1.2
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

        # Tambahkan query timestamp ringan agar tidak terkena cache lama
        $reqUrl = "{0}?t={1}" -f $rawUrl, (Get-Date -Format "yyyyMMddHHmmss")
        $req = [System.Net.HttpWebRequest]::Create($reqUrl)
        $req.Method = "GET"
        $req.Timeout = $TimeoutSec * 1000
        $req.ReadWriteTimeout = $TimeoutSec * 1000
        $req.UserAgent = "WinClientHardeningToolkit/$localVer"

        $resp = $req.GetResponse()
        $stream = $resp.GetResponseStream()
        $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
        $jsonText = $reader.ReadToEnd()
        $reader.Close()
        $resp.Close()

        $remoteInfo = $jsonText | ConvertFrom-Json
        if ($null -eq $remoteInfo -or [string]::IsNullOrWhiteSpace([string]$remoteInfo.version)) {
            throw "Format version.json dari GitHub tidak valid."
        }

        $remoteVer = [string]$remoteInfo.version
        $cmp = Compare-ToolkitSemVer -RemoteVer $remoteVer -LocalVer $localVer
        $hasUpdate = ($cmp -gt 0)

        $zipUrl = if (-not [string]::IsNullOrWhiteSpace([string]$remoteInfo.download_zip_url)) { [string]$remoteInfo.download_zip_url } else { $script:UpdDefaultZipUrl }
        $logUrl = if (-not [string]::IsNullOrWhiteSpace([string]$remoteInfo.changelog_url))    { [string]$remoteInfo.changelog_url }    else { $script:UpdDefaultLogUrl }
        $repUrl = if (-not [string]::IsNullOrWhiteSpace([string]$remoteInfo.repo_url))         { [string]$remoteInfo.repo_url }         else { $script:UpdDefaultRepoUrl }

        return New-Object PSObject -Property @{
            Status           = if ($hasUpdate) { "UpdateAvailable" } else { "UpToDate" }
            Online           = $true
            HasUpdate        = $hasUpdate
            LocalVersion     = $localVer
            RemoteVersion    = $remoteVer
            ReleasedAt       = if ($null -ne $remoteInfo.released_at) { [string]$remoteInfo.released_at } else { "" }
            DownloadZipUrl   = $zipUrl
            ChangelogUrl     = $logUrl
            RepoUrl          = $repUrl
            Highlights       = @($remoteInfo.highlights)
            ErrorMessage     = ""
        }
    } catch {
        return New-Object PSObject -Property @{
            Status           = "Offline"
            Online           = $false
            HasUpdate        = $false
            LocalVersion     = $localVer
            RemoteVersion    = ""
            ReleasedAt       = if ($null -ne $localInfo.released_at) { [string]$localInfo.released_at } else { "" }
            DownloadZipUrl   = if (-not [string]::IsNullOrWhiteSpace([string]$localInfo.download_zip_url)) { [string]$localInfo.download_zip_url } else { $script:UpdDefaultZipUrl }
            ChangelogUrl     = if (-not [string]::IsNullOrWhiteSpace([string]$localInfo.changelog_url))    { [string]$localInfo.changelog_url }    else { $script:UpdDefaultLogUrl }
            RepoUrl          = if (-not [string]::IsNullOrWhiteSpace([string]$localInfo.repo_url))         { [string]$localInfo.repo_url }         else { $script:UpdDefaultRepoUrl }
            Highlights       = @($localInfo.highlights)
            ErrorMessage     = $_.Exception.Message
        }
    }
}
