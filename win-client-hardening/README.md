# Windows 10/11 Client Security Hardening Toolkit (v2.2.0)

Paket skrip *baseline security hardening* 100% **Windows PowerShell 5.1** yang modular, **sinkron 2-arah dengan kondisi aktual PC (*Live State*)**, aman diuji di **VirtualBox**, dan mendukung **Windows 10/11 edisi Pro maupun Home** (*edition-aware*) khusus untuk komputer *client* kantor (otomatis menolak Windows Server).

---

## 1. Apa yang Baru di v2.2.0?

1. **Perbaikan Split-Token UAC — Akun `Service` Kini 100% Bebas Install `.exe` & `.msi`:**
   - Pada versi sebelumnya, kebijakan `DisableMSI = 1` dan global HKLM SRP (*Software Restriction Policy*) ikut memblokir akun Admin lokal non-built-in (efek *Split-Token UAC* Windows) ketika menginstal aplikasi dari `Downloads`/`Desktop`/`Temp`.
   - Mulai v2.2.0, `disable_msi_for_non_admins` dan `block_user_folder_exe_srp` otomatis dinonaktifkan & dibersihkan (sementara `AlwaysInstallElevated = 0` tetap aktif). Hasilnya: akun **`Service`** bebas menginstal `.exe` & `.msi` dari mana saja **tanpa perlu mengaktifkan built-in `Administrator`**, sementara seluruh akun **`Operator`** tetap terkunci ketat oleh `RestrictRun` + UAC + blokir CMD/Regedit + blokir WSH.
2. **Standarisasi Istilah Role: `Service` vs `Operator`:**
   - Mengganti istilah `Administrator` / `Admin` di seluruh UI & konfigurasi menjadi **`Service`** (akun default: `Service` / nama tampilan `Service`) agar tidak tertukar dengan staf *"Admin Gudang / Admin Keuangan"* di lingkungan kantor Indonesia.
   - Hanya ada 2 peran yang bersih dan jelas:
     - **`Service`** (grup Windows `Administrators`) — khusus Tim IT, bebas install & kelola sistem.
     - **`Operator`** (grup Windows `Users`) — khusus karyawan harian, tunduk pada *Strict App Whitelist*, *Strict Browser Whitelist-Only*, blokir CMD & Regedit.
3. **Daftar Manajemen User Super Bersih (Akun Bawaan Windows Disembunyikan Permanen):**
   - Tab **`Manajemen User`** otomatis menyembunyikan akun sistem bawaan Windows (`Administrator`, `Guest`, `DefaultAccount`, `WDAGUtilityAccount`) secara permanen tanpa tombol pembuka.
   - Penghapusan user dilengkapi opsi checkbox **`Sekalian hapus folder profil C:\Users\<nama>`** agar sisa akun lama bisa dibersihkan total dengan aman.
4. **Kebijakan Berbasis Role (*Role-Based Policy*) untuk Semua `Operator`:**
   - Saat ini PC bisa dipakai dengan 1 akun bersama `Operator` **atau** akun per-karyawan (misal `kasir1`, `lab_budi`) — **semua akun lokal ber-Role `Operator`** otomatis mendapat kebijakan `RestrictRun`, blokir CMD, dan blokir Regedit saat *Apply*, *Terapkan Whitelist*, tambah user baru ber-Role `Operator`, atau turun role dari `Service` → `Operator`.
   - Sebaliknya, menaikkan role user dari `Operator` → `Service` otomatis melepas seluruh batasan `RestrictRun`/CMD/Regedit dari profilnya.
5. **Fitur Inti dari v2.0 & v2.1 Tetap Aktif Penuh:**
   - **Strict App Whitelist (`RestrictRun`)** untuk `Operator` (aplikasi bawaan Windows terpercaya + daftar di tab `Whitelist App`, termasuk aplikasi di **Drive `D:\`** seperti **Mindray Hematologi** via `Browse .exe`).
   - **Strict Browser Whitelist-Only** (Chrome & Edge memblokir `*` secara otomatis; hanya **URL Allowlist** & **Extension Allowlist** yang bisa dibuka).
   - **Kontrol USB Berbasis Checkbox State + Badge Status Aktual** (`Blokir USB Storage`, sub-opsi `Read-Only`, dan `Blokir Transfer File HP MTP/WPD`).
   - **Sinkronisasi 2-Arah (*Live State*), Preview Perubahan (*Diff*), Disiplin `backups/` Fail-Safe + Exact Restore Snapshot**, dan **root folder rapi** (hanya 1 launcher `Run_Security_GUI.bat`).

---

## 2. SOP Instalasi PC Baru Tim IT (Skenario A — Bersih 2 Akun Tanpa Sisa)

Agar setiap PC kantor yang baru diinstal Windows selalu bersih, seragam, dan **hanya memiliki 2 akun** (`Service` & `Operator`):

1. **Saat Instalasi Windows 10/11 Baru (Layar OOBE / *Who's going to use this PC?*):**
   - Isi nama akun pertama langsung dengan: **`Service`** (password standar Tim IT).
   - *Jangan* membuat akun atas nama pribadi teknisi agar tidak ada folder profil sisa di `C:\Users`.
2. **Instal Aplikasi Kerja Wajib (Login sebagai `Service`):**
   - Instal driver, printer/scanner, **Accurate**, **Office 2021**, **AnyDesk**, browser (**Google Chrome**), serta aplikasi khusus divisi (misal **Mindray Hematologi** di Drive `D:\`).
3. **Jalankan Toolkit Hardening (Login sebagai `Service`):**
   - Salin atau `git clone` folder `win-client-hardening` ke PC (misal `C:\windows-security-toolkit\win-client-hardening`).
   - Klik 2x **`Run_Security_GUI.bat`** → klik **Yes** pada UAC.
   - Jika ada aplikasi khusus divisi (misal di Drive `D:\`), buka tab **`Whitelist App`** → klik **`Browse .exe`** → **`+ Tambah ke Daftar`** → **`Simpan ke config.local.json`**.
   - Buka tab **`Dashboard & Kontrol`** → klik **`Muat Template Kantor`** → klik **`Terapkan Perubahan`**.
   - Karena akun `Service` sudah ada, toolkit **hanya meminta password untuk membuat akun baru `Operator`**, lalu langsung menerapkan seluruh hardening & kebijakan `Operator`.
4. **Restart & Uji Cepat:**
   - Pastikan built-in `Administrator` Windows tetap nonaktif.
   - Login sebagai **`Operator`** → pastikan aplikasi kerja (Accurate, Office, Chrome situs allowlist, aplikasi Drive `D:\`) berjalan normal, sementara aplikasi di luar whitelist (misal Notepad++/game/CMD/Regedit) langsung ditolak.
   - **Selesai!** PC siap diserahkan ke karyawan dengan kondisi bersih: hanya 2 akun (`Service` & `Operator`).

> **Catatan untuk PC Lama / Master Clone VirtualBox:** Jika PC terlanjur memiliki akun lama (misal akun pribadi teknisi atau `Admin`), cukup login dengan **`Service`**, buka tab **`Manajemen User`**, lalu hapus akun lama tersebut (centang opsi hapus folder `C:\Users\<nama>` bila data sudah dipindahkan).

---

## 3. Fitur Keamanan Lengkap

- **Edition-Aware (Windows 10/11 Pro & Home):** Otomatis melewatkan fitur khusus Pro/Enterprise (`gpupdate`, Defender ASR) di Windows Home tanpa error, dan menolak Windows Server.
- **Identitas PC (HWID) & Hardware Spec:** Menampilkan Kode Unik PC (`PC-XXXX-XXXX-XXXX`), CPU, RAM, Disk C, IP, dan MAC di header GUI + tombol **Salin ID**.
- **Manajemen Akun `Service` & `Operator` + UAC:** Zero hardcoded password (input interaktif `****`), `AlwaysInstallElevated = 0`, `Service` bebas install `.exe`/`.msi`, seluruh akun `Operator` terkunci oleh *Role-Based RestrictRun*, blokir CMD, dan blokir Regedit.
- **Anti-Ransomware, Auto Screen Lock & Kunci ACL:** Blokir WSH (`.vbs`/`.js`/`.wsf`), SMBv1, AutoRun, LLMNR; Auto Screen Lock 10 menit; kunci NTFS ACL folder toolkit.
- **Microsoft Office 2021 Macro & Protected View:** Blokir macro dari internet, Protected View aktif, macro lokal dengan notifikasi (`vbawarnings = 2`).
- **Windows Defender PUA & Controlled Folder Access (CFA) + Whitelist:** Default **Accurate 5 / Firebird**, **Office 2021 (x64/x86)**, dan **AnyDesk** + editor `Browse .exe` di GUI.
- **Windows Firewall + Custom IP/Port Whitelist:** Blokir inbound SMB 445, izinkan Accurate Firebird (TCP 3050) & AnyDesk (TCP/UDP 7070), plus editor aturan IP/Port custom di GUI.
- **USB Storage & Transfer File HP (MTP/WPD):** Kontrol checkbox state (`Disable` / `ReadOnly` / `Enable`); keyboard, mouse, printer, dan barcode scanner USB tetap aman.
- **Google Chrome & Microsoft Edge Policy (Strict Whitelist-Only):** Blokir semua situs (`*`), hanya **URL Allowlist** & **Extension Allowlist** yang diizinkan, Safe Browsing, Download Restrictions, matikan Incognito/Guest/DevTools/Password Manager.
- **OpenSSH Server (Remote Service IT):** Instalasi & hardening OpenSSH khusus `Service`, pembatasan Firewall sumber IP (`LocalSubnet`), dukungan SSH Public Key.
- **Dual JSON (`config.json` + `config.local.json`):** `config.json` aman di repo Git public; override khusus kantor disimpan di `config.local.json` (diabaikan Git).

---

## 4. Struktur Folder v2.2.0

```text
win-client-hardening/
├── Run_Security_GUI.bat                 # Satu-satunya launcher utama di root (auto-elevate -> GUI v2.2)
├── config.json                          # Template baseline default kantor (aman untuk Git)
├── config.local.example.json            # Contoh file override lokal kantor
├── config.local.json                    # (Opsional, diabaikan Git) Override lokal PC/kantor
├── README.md                            # Dokumentasi lengkap, SOP Tim IT & panduan VirtualBox
│
├── cli/                                 # Launcher CLI lanjutan / darurat
│   ├── Run_CLI_Apply.bat                # Apply cepat via CLI (/dryrun, /replace, /nopause)
│   └── Run_Rollback.bat                 # Rollback via CLI (Auto Snapshot / /factory / /dryrun)
│
├── scripts/                             # Engine PowerShell 5.1 modular (komentar Bahasa Indonesia)
│   ├── gui.ps1                          # GUI WinForms v2.2.0 (7 Tab)
│   ├── scan_system.ps1                  # Scanner kondisi aktual PC (Live State)
│   ├── snapshot_manager.ps1             # Backup lengkap Fail-Safe & Exact Restore
│   ├── user_manager.ps1                 # Manajemen User Lokal (Role Service/Operator + Anti-Lockout)
│   ├── apply_hardening.ps1              # Engine utama hardening modular & Role-Based Operator Policy
│   ├── usb_control.ps1                  # Kontrol USB Storage & HP/MTP
│   ├── chrome_policy.ps1                # Kebijakan Google Chrome & Microsoft Edge (Whitelist-Only)
│   ├── ssh_control.ps1                  # Pengamanan OpenSSH Server (Remote Service IT)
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

## 5. Cara Mengembalikan Perubahan (Rollback)

- **Opsi Utama (Exact Restore):** Buka tab **`Backup & Rollback`** → pilih snapshot terbaru dari dropdown → klik **`Pulihkan ke Snapshot Terpilih`** untuk mengembalikan Registry, Firewall, `sshd_config`, Defender CFA, dan ExecutionPolicy persis seperti sebelum perubahan.
- **Opsi Cadangan (Reset Default Windows):** Jika folder `backups\` kosong atau ingin menyapu bersih seluruh kebijakan ke default standar Windows, klik **`Reset Total ke Default Windows`** di bagian bawah tab yang sama (akun `Service` & `Operator` tidak dihapus otomatis).

---

## 6. Mode CLI (Opsional di Folder `cli\`)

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
