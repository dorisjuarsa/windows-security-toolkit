# Windows 10/11 Client Security Hardening Toolkit (v2.1.0)

Paket skrip *baseline security hardening* 100% **Windows PowerShell 5.1** yang modular, **sinkron 2-arah dengan kondisi aktual PC (*Live State*)**, aman diuji di **VirtualBox**, dan mendukung **Windows 10/11 edisi Pro maupun Home** (*edition-aware*) khusus untuk komputer *client* kantor (otomatis menolak Windows Server).

---

## 1. Apa yang Baru di v2.1.0?

1. **Strict Application Whitelist (`RestrictRun`) Khusus Akun `Operator`:**
   - Akun **`Operator`** HANYA boleh membuka aplikasi bawaan Windows terpercaya (Explorer, Start Menu, Search, Printer `splwow64.exe`, Calculator, Notepad bawaan, Snipping Tool, Paint) + seluruh aplikasi di **Tab `Whitelist App`** (**Accurate, Office 2021, AnyDesk**, serta aplikasi tambahan di Drive `C:\` maupun **`D:\`** seperti **Mindray Hematologi** via `Browse .exe`).
   - Aplikasi pihak ketiga di luar Whitelist (seperti `notepad++.exe`, game, Telegram, dll.) **langsung ditolak Windows** saat dibuka oleh `Operator`, sementara akun **`Admin` tetap bebas membuka semuanya 100%**.
   - Tombol 1-klik **`Terapkan Whitelist Sekarang`** di tab `Whitelist App` langsung menyelaraskan `RestrictRun` Operator, Defender CFA, dan Firewall sekaligus.
2. **Kebijakan Browser Chrome & Edge — Full Strict Whitelist-Only:**
   - Kotak *URL Blocklist* dihilangkan agar jauh lebih sederhana dan ketat: di balik layar `URLBlocklist` otomatis diisi `*` (blokir seluruh internet).
   - Teknisi cukup mengelola **URL Allowlist** dan **Extension Allowlist** di tab `USB & Chrome`.
3. **Kontrol USB Berbasis Checkbox State + Badge Status Aktual:**
   - Mengganti 3 tombol terpisah dengan kontrol checkbox yang sinkron dengan kondisi aktual PC (`Blokir USB Storage`, sub-opsi `Hanya Baca / Read-Only`, dan `Blokir Transfer File HP MTP/WPD`) + badge status langsung + 1 tombol **`Terapkan Kebijakan USB`**.
4. **Sinkronisasi 2-Arah (*Live State*), Manajemen User Lokal (Anti-Lockout) & Disiplin `backups/` Fail-Safe (dari v2.0):**
   - Saat GUI dibuka, `scripts\scan_system.ps1` otomatis membaca kondisi nyata PC saat ini (checkbox modul, mode USB, kebijakan Chrome/Edge yang sedang aktif, daftar User, dan snapshot).
   - Perubahan manual yang pernah dibuat admin di luar aplikasi **terbaca** dan terlindungi oleh mode default **`Merge (Gabung - Aman)`**.
   - Tombol **`Muat Template Kantor`** memuat `config.json` + `config.local.json` dengan pilihan eksplisit **Gabung (Merge)** atau **Samakan Total (Replace)**.
   - Sebelum menerapkan perubahan, muncul **Preview Perubahan (*Diff*)** agar teknisi melihat persis apa yang akan diubah.
2. **Tab Manajemen User Lokal (`scripts\user_manager.ps1`) + Pagar Pengaman Anti-Lockout:**
   - Lihat daftar seluruh akun lokal secara *live*, tambah user baru, ubah Nama Tampilan (*Full Name*) atau rename username, ubah peran (`Administrator` ↔ `Standard User`), reset password (`****`), aktif/nonaktifkan, dan hapus akun.
   - **Anti-Lockout:** Melarang menghapus, menonaktifkan, atau menurunkan hak akun yang sedang login maupun Administrator aktif terakhir, serta melindungi akun *built-in* Windows.
3. **Pemisahan Disiplin `logs/` vs `backups/` (Fail-Safe Exact Restore):**
   - **`logs/`** kini khusus berisi file log audit aktivitas saja (`hardening_*.log`, `rollback_*.log`, `user_mgmt_*.log`).
   - **`backups/backup_YYYYMMDD_HHMMSS/`** menyimpan backup lengkap sebelum setiap perubahan: seluruh cabang **Registry (`.reg`)**, **Windows Firewall (`firewall_*.wfw`)**, **`sshd_config_*.bak`**, dan **`state_before_*.json`** (mencatat key Registry yang dulunya belum ada, Defender CFA/PUA/ASR, serta ExecutionPolicy).
   - **Fail-Safe:** Jika backup gagal dibuat, proses Apply otomatis dibatalkan sebelum menyentuh Registry.
   - **Tab `Backup & Rollback` di GUI:** Opsi utama **Pulihkan ke Snapshot Terpilih (*Exact Restore*)** untuk kembali persis seperti sebelumnya, ditambah opsi cadangan **Reset Total ke Default Windows**.
4. **Struktur Folder Root Super Rapi:**
   - Di root `win-client-hardening/`, hanya tampil **1 launcher utama**: **`Run_Security_GUI.bat`**.
   - Launcher CLI lanjutan/darurat (`Run_CLI_Apply.bat` & `Run_Rollback.bat`) dirapikan ke subfolder **`cli/`**.

---

## 2. Fitur Keamanan Lengkap

- **Edition-Aware (Windows 10/11 Pro & Home):** Otomatis melewatkan fitur khusus Pro/Enterprise (`gpupdate`, Defender ASR) di Windows Home tanpa error, dan menolak Windows Server.
- **Identitas PC (HWID) & Hardware Spec:** Menampilkan Kode Unik PC (`PC-XXXX-XXXX-XXXX`), CPU, RAM, Disk C, IP, dan MAC di header GUI + tombol **Salin ID**.
- **Akun Kantor (`Admin` & `Operator`) + UAC:** Zero hardcoded password (input interaktif `****`), akun bawaan VM tidak disentuh, blokir MSI non-admin, blokir CMD & Regedit khusus profil `Operator`.
- **Anti-Ransomware, SRP, Auto Screen Lock & Kunci ACL:** Blokir WSH (`.vbs`/`.js`/`.wsf`), SMBv1, AutoRun, LLMNR; SRP blokir `.exe`/skrip di `Downloads`/`Desktop`/`AppData`/`Temp` (khusus non-Admin); Auto Screen Lock 10 menit; kunci NTFS ACL folder toolkit.
- **Microsoft Office 2021 Macro & Protected View:** Blokir macro dari internet, Protected View aktif, macro lokal dengan notifikasi (`vbawarnings = 2`).
- **Windows Defender PUA & Controlled Folder Access (CFA) + Whitelist:** Default **Accurate 5 / Firebird**, **Office 2021 (x64/x86)**, dan **AnyDesk** + editor Browse `.exe` di GUI.
- **Windows Firewall + Custom IP/Port Whitelist:** Blokir inbound SMB 445, izinkan Accurate Firebird (TCP 3050) & AnyDesk (TCP/UDP 7070), plus editor aturan IP/Port custom di GUI.
- **USB Storage & Transfer File HP (MTP/WPD):** Mode `Disable` / `ReadOnly` / `Enable` (keyboard, mouse, printer, dan barcode scanner USB tetap aman).
- **Google Chrome & Microsoft Edge Policy:** Mode `blacklist_specific` / `whitelist_only`, blokir ekstensi `*` + allowlist, Safe Browsing, Download Restrictions, matikan Incognito/Guest/DevTools/Password Manager.
- **OpenSSH Server (Remote Admin IT):** Instalasi & hardening OpenSSH khusus `Admin`, pembatasan Firewall sumber IP (`LocalSubnet`), dukungan SSH Public Key.
- **Dual JSON (`config.json` + `config.local.json`):** `config.json` aman di repo Git public; override khusus kantor disimpan di `config.local.json` (diabaikan Git).

---

## 3. Struktur Folder v2.0

```text
win-client-hardening/
├── Run_Security_GUI.bat                 # Satu-satunya launcher utama di root (auto-elevate -> GUI v2.0)
├── config.json                          # Template baseline default kantor (aman untuk Git)
├── config.local.example.json            # Contoh file override lokal kantor
├── config.local.json                    # (Opsional, diabaikan Git) Override lokal PC/kantor
├── README.md                            # Dokumentasi lengkap & panduan VirtualBox
│
├── cli/                                 # Launcher CLI lanjutan / darurat
│   ├── Run_CLI_Apply.bat                # Apply cepat via CLI (/dryrun, /replace, /nopause)
│   └── Run_Rollback.bat                 # Rollback via CLI (Auto Snapshot / /factory / /dryrun)
│
├── scripts/                             # Engine PowerShell 5.1 modular (komentar Bahasa Indonesia)
│   ├── gui.ps1                          # GUI WinForms v2.0 (7 Tab)
│   ├── scan_system.ps1                  # Scanner kondisi aktual PC (Live State)
│   ├── snapshot_manager.ps1             # Backup lengkap Fail-Safe & Exact Restore
│   ├── user_manager.ps1                 # Manajemen User Lokal + Anti-Lockout
│   ├── apply_hardening.ps1              # Engine utama hardening modular
│   ├── usb_control.ps1                  # Kontrol USB Storage & HP/MTP
│   ├── chrome_policy.ps1                # Kebijakan Google Chrome & Microsoft Edge
│   ├── ssh_control.ps1                  # Pengamanan OpenSSH Server (Remote Admin IT)
│   └── rollback.ps1                     # Pemulihan Snapshot & Reset Default Windows
│
├── logs/                                # KHUSUS log aktivitas (diabaikan Git)
│   └── .gitkeep
│
└── backups/                             # KHUSUS backup snapshot ber-timestamp (diabaikan Git)
    ├── .gitkeep
    └── backup_YYYYMMDD_HHMMSS/
        ├── state_before_YYYYMMDD_HHMMSS.json
        ├── firewall_YYYYMMDD_HHMMSS.wfw
        ├── sshd_config_YYYYMMDD_HHMMSS.bak
        └── registry/*_YYYYMMDD_HHMMSS.reg
```

---

## 4. Cara Menjalankan & Menguji di VirtualBox

1. **Buat Snapshot VirtualBox** sebelum uji coba (misal `Clean-Before-Test`).
2. Salin folder `win-client-hardening` ke dalam VM Windows 10/11 (misal `C:\Tools\win-client-hardening`).
3. Klik dua kali **`Run_Security_GUI.bat`** → klik **Yes** pada UAC:
   - Saat terbuka, GUI langsung menampilkan **kondisi aktual PC saat ini (*Live State*)**.
   - Untuk menerapkan standar kantor pada PC baru, klik **`Muat Template Kantor`** → pilih **Yes (Gabung/Merge)** atau **No (Samakan Total/Replace)**.
   - Centang **`Mode Simulasi (Dry-Run)`** terlebih dahulu → klik **`Terapkan Perubahan`** untuk melihat Preview *Diff* dan simulasi log tanpa mengubah sistem.
   - Hapus centang Dry-Run → klik **`Terapkan Perubahan`** → masukkan password aman (`****`) bila akun `Admin`/`Operator` belum ada → tunggu selesai lalu **Restart VM**.
4. **Mengelola User Lokal:** Buka tab **`Manajemen User`** untuk menambah, rename, ubah peran, reset password, atau menonaktifkan user secara aman.
5. **Mengembalikan Perubahan (Rollback):**
   - Buka tab **`Backup & Rollback`** → pilih snapshot terbaru dari dropdown → klik **`Pulihkan ke Snapshot Terpilih`** untuk mengembalikan PC persis seperti sebelum perubahan.
   - Jika ingin mereset total ke default standar Windows, gunakan tombol cadangan **`Reset Total ke Default Windows`** di bagian bawah tab yang sama.

---

## 5. Mode CLI (Opsional di Folder `cli\`)

```bat
:: Simulasi (Dry-Run) tanpa mengubah sistem
cli\Run_CLI_Apply.bat /dryrun

:: Terapkan langsung sesuai config.json + config.local.json (mode Merge)
cli\Run_CLI_Apply.bat

:: Rollback otomatis ke Exact Snapshot terbaru di folder backups\
cli\Run_Rollback.bat

:: Reset total ke default Windows
cli\Run_Rollback.bat /factory
```
