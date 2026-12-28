# Windows Security Toolkit (`v3.0.1`)

**Repository:** `https://github.com/dorisjuarsa/windows-security-toolkit`  
Aplikasi *baseline security hardening* & optimasi performa **Windows 10/11 (Pro & Home)** berbasis arsitektur **Hybrid Go (Golang) + Embedded Web Dashboard + Embedded PowerShell 5.1 Security Engine** — khusus untuk komputer *client* kantor, PC alat lab, dan PC Web LIS (otomatis menolak Windows Server).

---

## 1. Keunggulan Arsitektur Hybrid `v3.0.0`

- **100% Pure Go Frontend & Orchestrator (`CGO_ENABLED=0`):** Tanpa dependensi eksternal, tanpa jendela CMD hitam (`-H=windowsgui`), otomatis meminta UAC *Run as Administrator*, dan berjalan On-Demand lewat **Mini System Tray**.
- **Embedded PowerShell 5.1 Security Engine:** Seluruh skrip keamanan teruji di `win-client-hardening/scripts/*.ps1` ditanam ke dalam `WindowsSecurityToolkit.exe` dan disinkronkan otomatis ke folder `scripts/` — menjaga 100% stabilitas engine sambil memastikan update 1-klik selalu menyelaraskan UI & engine bersamaan.
- **Keamanan Akses Lokal Ketat:** Dashboard Web (`//go:embed`) hanya berjalan di **`127.0.0.1`** dengan **token sesi acak** (`HttpOnly; SameSite=Strict`) — tidak dapat diakses komputer lain di LAN.
- **Live Log Streaming Real-Time (SSE) & Auto-Save Lintas Tab:** Output PowerShell langsung tampil berwarna tanpa *freeze*, dan tombol `Terapkan Perubahan` otomatis menyimpan perubahan di Tab Browser, Firewall & SSH, serta Whitelist App ke `config.local.json`.
- **Installer Hybrid (`WindowsSecurityToolkit-Setup.exe`) & Auto-Update 1-Klik (SHA-256):** Pasang rapi ke `C:\WindowsSecurityToolkit\` tanpa pernah menimpa `config.local.json`, `logs\`, maupun `backups\`.

---

## 2. Ringkasan 8 Modul Utama

1. **Hardening Utama:** Role `Service` (bebas install `.exe`/`.msi` & bebas browsing 100%) vs `Operator` (Kernel SRP khusus profil Operator + `RestrictRun` + blokir CMD/Regedit + `AlwaysInstallElevated=0`), UAC Secure Desktop, Anti-Ransomware (WSH, SMBv1, AutoRun, LLMNR), Office 2021 Macro & Protected View, Defender PUA + CFA.
2. **Manajemen User:** Role `Service` & `Operator`, akun bawaan Windows disembunyikan permanen, sinkronisasi otomatis kebijakan saat buat user / ubah role `Operator ↔ Service`, dan opsi hapus folder `C:\Users\<nama>`.
3. **USB & Browser:** Kontrol USB Storage (`Disable`/`ReadOnly`/`Enable`) + blokir MTP/HP; Chrome & Edge **Strict Whitelist-Only khusus Role `Operator`** (mendukung `file://*`, `blob:*`, `data:*`, `about:blank`, `chrome://print`, `edge://print` untuk Web LIS & PDF lokal).
4. **Firewall & SSH:** 8 preset siap centang (`Both`/`Inbound`/`Outbound`) dengan tabel IP 1 kolom tanpa koma, serta OpenSSH Server khusus Role `Service`.
5. **Whitelist App:** Kelola aplikasi kerja (termasuk Drive `D:\` seperti Mindray Hematologi / `UniversalPrinterServer.exe`) dengan dialog native Win32 **`Browse .exe`**.
6. **Optimasi & Utility (Auto Live Scan):** 8 optimasi hemat RAM, **Optimasi Printer Jaringan** (matikan `SNMP Status Enabled` & `Enable Bidirectional Support` + restart Spooler), serta **Anti-Sleep & USB Selalu Aktif** (`Sleep/Hibernate = Never` + `USB Selective Suspend = Off` + pilihan waktu **Matikan Monitor** `5/10/15/30` menit agar TCP Print Server & Middleware Lab tidak pernah mati).
7. **Backup & Rollback:** Backup Fail-Safe ber-timestamp (`backups\`) dengan pemulihan 1 klik **Exact Restore Snapshot** dan opsi cadangan **Reset Total Default Windows**.
8. **Log Eksekusi:** Terminal streaming SSE real-time + audit log permanen di `logs\`.

---

## 3. Cara Install di Windows

Unduh installer resmi dari:
- Direct: `https://github.com/dorisjuarsa/windows-security-toolkit/raw/main/dist/WindowsSecurityToolkit-Setup.exe`
- Releases: `https://github.com/dorisjuarsa/windows-security-toolkit/releases`

Atau tetap gunakan mode PowerShell CLI/WinForms klasik di folder `win-client-hardening/` (lihat [win-client-hardening/README.md](win-client-hardening/README.md)).

---

## 4. Cara Build untuk Developer (Ubuntu / Linux — Go 1.24+)

```bash
# 1. Static check (Linux & Windows) + unit tests
go vet ./...
GOOS=windows GOARCH=amd64 go vet ./...
go test -race -v ./...

# 2. Cross-compile WindowsSecurityToolkit.exe, update exe_sha256, paket ZIP, & Setup.exe
chmod +x build.sh
./build.sh

# 3. Rilis ke GitHub (otomatis memicu GitHub Actions membuat GitHub Release)
git tag -a v3.0.0 -m "Release v3.0.0 (Hybrid Go + Embedded Web UI)"
git push origin main && git push origin v3.0.0
```
