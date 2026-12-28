# Changelog — Windows 10/11 Client Security Hardening Toolkit

Semua perubahan penting pada setiap rilis resmi toolkit dicatat di sini agar tim IT selalu mengetahui perbaikan keamanan dan fitur terbaru sebelum mengunduh & menerapkan pembaruan.

---

## [3.0.4] — 2026-12-28
### Overlay Kunci Layar & Pop-up Status Selesai pada Seluruh Proses
- **Full-Screen Lock Overlay di Semua Proses Eksekusi:** Setiap klik tombol aksi (Terapkan Hardening Utama, Optimasi & Utility, USB, Browser, Firewall & SSH, Whitelist App, Manajemen User, Backup Snapshot, Exact Restore, & Reset Total) kini mengunci layar dengan overlay spinner + 1 baris status progres real-time agar pengguna tidak salah klik selama proses berlangsung.
- **Pop-up Konfirmasi Hasil Selesai (`Berhasil` / `Gagal`):** Begitu proses selesai dan status PC diperbarui, langsung muncul dialog hasil yang jelas dengan tombol `OK, Mengerti` & opsi `Lihat Detail Log` (tidak lagi memaksa pengguna membaca log teknis untuk memastikan selesai).

---

## [3.0.3] — 2026-12-28
### Safety Screen Lock saat Memindai & Log Bersih
- **Screen Lock Overlay Otomatis saat Live Scan:** Menambahkan overlay kunci layar penuh (*blur + spinner*) setiap kali Dashboard sedang memuat awal (`init`), *refresh* halaman, klik `Scan Live`, klik `Baca dari PC (Live)`, atau saat *Auto Live Scan* Tab `Optimasi & Utility` berjalan — mencegah teknisi menekan tombol sebelum seluruh status aktual PC selesai dibaca.
- **Mencakup Perbaikan `v3.0.2`:** Log Eksekusi bebas `#< CLIXML` dan bebas warning palsu ACL key `Feeds` di Windows 10 22H2 / Win 11.

---

## [3.0.2] — 2026-12-28
### Log Eksekusi Bersih (Bebas CLIXML & False Warning Feeds)
- **Log Real-Time Bebas `#< CLIXML`:** Menambahkan `$ProgressPreference = 'SilentlyContinue'`, flag `-OutputFormat Text`, serta filter baris CLIXML pada `internal/engine/runner.go` agar terminal Log Eksekusi di Web Dashboard selalu bersih dan mudah dibaca.
- **Pembersihan Peringatan Palsu `Feeds` Win 10/11:** Menambahkan `-ErrorAction SilentlyContinue` pada penulisan key user `Feeds` di `utility_tweak.ps1` (Windows 10 22H2 / Win 11 mengunci ACL key tersebut, sementara HKLM Policy sudah menonaktifkan News & Interests secara menyeluruh).

---

## [3.0.1] — 2026-12-28
### Pengaturan Daya Anti-Sleep & Matikan Monitor (`Tab Optimasi & Utility`)
- **Opsi #8 — Anti-Sleep & USB Selalu Aktif (`powercfg`):** Memisahkan pengaturan **Sleep** dan **Layar** khusus untuk PC kantor, PC Print Server TCP (`9100`/`9191`), dan PC Alat Lab / Middleware:
  - Menyetel **Sleep AC = Never (`0`)**, **Hibernate AC = Never (`0`)**, dan mematikan **USB Selective Suspend** agar layanan TCP, printer USB, dan AnyDesk tidak pernah terputus saat PC idle.
  - Menyediakan dropdown pilihan waktu **Matikan Monitor (*Turn off display*)**: `5 Menit`, `10 Menit` *(default)*, `15 Menit`, `30 Menit`, atau `Layar Selalu Nyala` — tetap hemat listrik & aman bersama Auto Screen Lock tanpa mematikan proses jaringan.
  - Mendukung penuh **Auto Live Scan** saat Tab `Optimasi & Utility` dibuka (membaca status aktual `powercfg /query SCHEME_CURRENT` via GUID lintas bahasa Windows).

---

## [3.0.0] — 2026-12-28
### Arsitektur Hybrid Go (Golang) + Embedded Web Dashboard + Embedded PS1 Engine
- **Single Binary `WindowsSecurityToolkit.exe` (Pure Go `CGO_ENABLED=0`):** Mengganti antarmuka WinForms dengan Dashboard Web modern (`//go:embed`) yang ringan (~8 MB), responsif, bebas jendela CMD hitam (`-H=windowsgui`), dilengkapi **auto-elevate UAC** (`ShellExecuteW runas`) dan **Mini System Tray On-Demand** (tanpa auto-start).
- **Embedded PowerShell 5.1 Engine:** Seluruh skrip keamanan yang sudah teruji (`apply_hardening.ps1`, `chrome_policy.ps1`, `user_manager.ps1`, `snapshot_manager.ps1`, `usb_control.ps1`, `ssh_control.ps1`, `utility_tweak.ps1`, `scan_system.ps1`, `rollback.ps1`) ditanam ke dalam binary dan disinkronkan otomatis ke `scripts/` saat start — nol regresi engine keamanan sekaligus bebas versi belang saat update!
- **Keamanan Dashboard Lokal Ketat:** Hanya di-bind ke `127.0.0.1` (default port `9292`, auto-fallback bila terpakai) dan diproteksi **session token acak** (`HttpOnly; SameSite=Strict` cookie + validasi `Origin` & loopback). Password user dikirim aman lewat environment variable sementara (tidak pernah lewat argumen CLI atau log).
- **UX Baru Anti Lupa Simpan & Live Log SSE:** Klik `Terapkan Perubahan` di Tab `Hardening Utama` kini otomatis ikut menyimpan perubahan di Tab Browser, Firewall & SSH, serta Whitelist App ke `config.local.json`. Output eksekusi mengalir real-time berwarna lewat *Server-Sent Events* (SSE), lengkap dengan dialog native Win32 `Browse .exe` dan Auto Live Scan di Tab `Optimasi & Utility`.
- **`WindowsSecurityToolkit-Setup.exe` & 1-Klik Auto-Update SHA-256:** Installer GUI Hybrid Online/Offline memasang rapi ke `C:\WindowsSecurityToolkit\` (melindungi `config.local.json`, `logs\`, & `backups\`), ditambah tombol 1-klik **Update Sekarang** di header Dashboard dengan verifikasi header PE `MZ` & checksum `exe_sha256` serta *atomic swap* (`.exe` → `.exe.old`).
- **Build Pipeline Linux → Windows & GitHub Actions:** `./build.sh` menghasilkan sekaligus `Setup.exe`, portable `.exe`, `exe_sha256`, dan paket `.zip`, plus `.github/workflows/release.yml` otomatis rilis saat push tag `v*`.
- **Siap Ekosistem `UniversalPrinterServer`:** Menambahkan `C:\UniversalPrinterServer\UniversalPrinterServer.exe` (dan fallback `Program Files`) ke default `whitelisted_apps` agar Auto-Start All Users di akun `Operator` langsung lolos `RestrictRun`, Defender CFA, & Firewall tanpa bolak-balik tambah whitelist manual.

---

## [2.2.3] — 2026-12-23
### Kebijakan Browser Chrome & Edge Per-Role (`Operator`-Only, `Service` Bebas 100%)
- **Akun `Service` Kini 100% Bebas Browsing:** Memindahkan penulisan kebijakan Google Chrome & Microsoft Edge (`URLBlocklist = "*"`, `URLAllowlist`, ekstensi, Safe Browsing, dll.) dari level global mesin (`HKLM`) ke hive profil masing-masing akun ber-Role **`Operator`** (`HKEY_USERS\<OperatorSID>\Software\Policies\Google\Chrome` & `Microsoft\Edge`) dengan opsi default `"apply_to_operators_only": true`.
- **Migrasi Otomatis & Pembersihan `HKLM` Lama:** Saat menerapkan ulang di PC yang sebelumnya memakai `v2.2.0`–`v2.2.2`, toolkit otomatis menyalin daftar `URLAllowlist` lama ke profil `Operator` (mode `Merge`) lalu menghapus kebijakan global `HKLM` dan hive akun `Service` agar teknisi `Service` langsung bebas browsing.
- **Sinkronisasi Otomatis Lifecycle User & Live Scan:** Membuat user `Operator` baru atau menurunkan `Service` → `Operator` di Tab `Manajemen User` otomatis menerapkan kebijakan Chrome & Edge; menaikkan `Operator` → `Service` otomatis mencabut blokir browser dari akun tersebut; serta `scan_system.ps1`, Dashboard, dan `Reset-ChromePolicy` mendukung penuh deteksi & pembersihan per-profil.

---

## [2.2.2] — 2026-12-23
### Kompatibilitas Web LIS, Preview Tab Baru & File Lokal
- **Default Browser `url_allowlist` Lebih Fleksibel Tanpa Membuka Internet:** Menambahkan `file://*`, `blob:*`, `data:*`, `about:blank`, `chrome://print`, dan `edge://print` ke `config.json` agar preview PDF/laporan di tab baru pada Web LIS, file lokal (`.pdf`/`.png`/laporan alat), serta cetak dari browser selalu lancar sambil tetap memblokir 100% situs internet luar (`*`).
- **Pembaruan Dokumentasi (`README.md`):** Diselaraskan dengan seluruh fitur `v2.2.2` (8 Tab GUI termasuk `Optimasi & Utility` + Optimasi Printer SNMP/BiDi, `Auto-Update Checker`, `version.json`, `CHANGELOG.md`, serta panduan fleksibel untuk PC Kantor, PC Alat Lab, dan PC Web LIS).

---

## [2.2.1] — 2026-12-23
### Optimasi Printer Jaringan (Pendamping `windows-printer-server`)
- **Opsi #7 di Tab `Optimasi & Utility` (Berbasis Auto Live Scan):** Menambahkan centangan **`Optimasi Printer Jaringan`** untuk mematikan otomatis **`SNMP Status Enabled`** pada seluruh *Standard TCP/IP Printer Port* (`9100`/LAN) dan mematikan **`Enable Bidirectional Support`** pada seluruh printer fisik/jaringan (mengabaikan printer virtual PDF/XPS/Fax/OneNote) disertai restart layanan `Spooler` otomatis agar printer Inkjet/Laser/Dot-Matrix tidak macet saat mencetak via Port `9100`.
- **Backup Snapshot:** `snapshot_manager.ps1` otomatis ikut mencadangkan cabang Registry `Standard TCP/IP Port\Ports` sebelum perubahan.

---

## [2.2.0] — 2026-12-21 *(Rilis Perdana Siap Produksi)*

### Keamanan Inti & Manajemen Role (`Service` vs `Operator`)
- **Arsitektur PowerShell 5.1 Modular & Edition-Aware:** Mendukung penuh Windows 10/11 Pro maupun Home (otomatis menolak Windows Server) serta aman diuji di VirtualBox.
- **Standarisasi Role `Service` & `Operator`:** Memisahkan tegas akun IT (**`Service`**) dari akun kerja harian karyawan (**`Operator`**) tanpa *hardcoded password*. Akun bawaan sistem Windows (`Administrator`, `Guest`, `DefaultAccount`, `WDAGUtilityAccount`) disembunyikan permanen di Tab `Manajemen User`, lengkap dengan pagar pengaman Anti-Lockout dan opsi hapus folder `C:\Users\<nama>`.
- **Kernel SRP Khusus Profil `Operator` + Strict App Whitelist (`RestrictRun`):** Akun **`Service`** 100% bebas menginstal `.exe` & `.msi` (memperbaiki kendala *Split-Token UAC*), sementara seluruh akun ber-Role **`Operator`** diblokir di level Kernel Windows pada folder profilnya (`Downloads`, `Desktop`, `Documents`, `AppData`, `Temp`), ditambah lapisan `RestrictRun` (mendukung aplikasi Drive `D:\` seperti Mindray Hematologi via `Browse .exe`), blokir CMD/Regedit, dan `AlwaysInstallElevated = 0`.
- **Anti-Ransomware, UAC, Office 2021 & Defender CFA:** UAC Secure Desktop, blokir WSH (`.vbs`/`.js`/`.wsf`), SMBv1, AutoRun, LLMNR, Auto Screen Lock, kunci NTFS ACL folder toolkit, proteksi Macro & Protected View Office 2021, serta Windows Defender PUA & Controlled Folder Access dengan whitelist default **Accurate, Office 2021, & AnyDesk**.

### Browser, USB, Firewall & OpenSSH
- **Browser Chrome & Edge — Strict Whitelist-Only:** Memblokir seluruh internet (`*`) dan semua ekstensi secara default; teknisi mengelola **URL Allowlist** & **Extension Allowlist** lewat tabel 1 kolom yang bersih (anti spasi/backspace tak sengaja).
- **Kontrol USB Berbasis Checkbox State:** Mendukung mode `Disable`, `ReadOnly`, dan blokir transfer file HP (`MTP/WPD`) dengan badge status aktual (keyboard, mouse, printer, & barcode scanner USB tetap normal).
- **Windows Firewall + 8 Preset Siap Centang:** Default Inbound = Block & Outbound = Allow, dilengkapi preset siap centang (Blokir SMB `445`, Accurate `3050`, AnyDesk `7070`, Printer RAW `9100`, Printer LPD/IPP `515,631`, Middleware Alat Hematologi/LIS `5100` arah `Both`, SMB Out, Ping LAN) dengan jendela form edit & tabel IP 1 kolom tanpa koma.
- **OpenSSH Server (Remote Service IT):** Pembatasan akses khusus akun Role `Service` (`CheckedListBox`), daftar IP 1 kolom (`LocalSubnet`), dan dukungan SSH Public Key.

### Produktivitas Tim IT, Optimasi & Safety
- **Sinkronisasi 2-Arah (*Live State*) & Dual JSON:** Saat GUI dibuka langsung membaca kondisi aktual PC, menampilkan Kode Unik PC (`HWID`) & spek hardware, Preview Perubahan (*Diff*), mode daftar `Merge`/`Replace`, serta menyimpan override kantor ke `config.local.json` (auto-save per tab, aman dari Git).
- **Tab `Optimasi & Utility` (Hemat RAM):** 6 optimasi resmi Windows yang aman & reversibel (Animasi Jendela, Sembunyikan Pencarian Taskbar, News & Interests / Widgets, Bing Start Menu, Tips & Iklan Windows, Xbox Game Bar & Game DVR) dengan **Auto Live Scan saat tab dibuka** serta sinkronisasi ke seluruh profil `Service` & `Operator`.
- **Disiplin `logs/` vs `backups/` Fail-Safe & Exact Restore:** Backup lengkap ber-timestamp (Registry `.reg`, Firewall `.wfw`, `sshd_config`, Defender & state JSON) wajib tercipta sebelum setiap perubahan, dengan pemulihan 1 klik **Exact Restore Snapshot** dan opsi cadangan **Reset Total ke Default Windows**.
- **Struktur Root Rapi & Auto-Update Checker:** Hanya 1 launcher utama `Run_Security_GUI.bat` di root (skrip CLI di `cli/`), jendela responsif `1080x740` (Resizable & Maximize), serta deteksi otomatis versi terbaru dari GitHub Public Repo lengkap dengan pratinjau Changelog & link unduh ZIP manual.
