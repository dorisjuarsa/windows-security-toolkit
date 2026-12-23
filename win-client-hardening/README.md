# Windows 10/11 Client Security Hardening Toolkit (v2.2.3)

Paket skrip *baseline security hardening* & optimasi performa 100% **Windows PowerShell 5.1** yang modular, **sinkron 2-arah dengan kondisi aktual PC (*Live State*)**, aman diuji di **VirtualBox**, dan mendukung **Windows 10/11 edisi Pro maupun Home** (*edition-aware*) khusus untuk komputer *client* kantor, PC alat lab, dan PC Web LIS (otomatis menolak Windows Server).

---

## 1. Fitur Utama v2.2.3

1. **Standarisasi Role `Service` vs `Operator` + Bebas Penuh untuk `Service`:**
   - Memisahkan tegas akun IT (**`Service`**) dan akun kerja harian karyawan (**`Operator`**).
   - Akun **`Service`** **100% bebas menginstal `.exe`/`.msi` maupun browsing semua situs internet** (memperbaiki kendala *Split-Token UAC* & kebijakan browser global tanpa perlu mengaktifkan built-in `Administrator`), sementara seluruh akun ber-Role **`Operator`** dikunci di level **Kernel Windows (SRP khusus profil Operator)** pada `Downloads`/`Desktop`/`Documents`/`AppData`/`Temp` + **`RestrictRun`** + blokir CMD/Regedit + `AlwaysInstallElevated = 0`.
   - Tab **`Manajemen User`** menyembunyikan akun bawaan sistem Windows (`Administrator`, `Guest`, `DefaultAccount`, `WDAGUtilityAccount`) secara permanen, bebas baris draft semu, tombol `Aktifkan/Nonaktifkan` dinamis, sinkronisasi otomatis kebijakan saat tambah user / ubah role `Operator` ↔ `Service`, dan opsi hapus folder `C:\Users\<nama>`.
2. **Browser Chrome & Edge — Strict Whitelist-Only Khusus `Operator` (`Service` Bebas 100%):**
   - Kebijakan ketat (`URLBlocklist = "*"` & blokir ekstensi) diterapkan **khusus pada hive profil akun ber-Role `Operator`** (`apply_to_operators_only = true`), sementara `HKLM` global & akun `Service` dibersihkan otomatis sehingga tim IT tetap bebas mengunduh driver/installer.
   - Dikelola lewat **tabel 1 kolom** (anti spasi/backspace tak sengaja) + *auto-save* ke `config.local.json`. Default `url_allowlist` sudah mengizinkan skema non-internet aman (**`file://*`**, **`blob:*`**, **`data:*`**, **`about:blank`**, **`chrome://print`**, **`edge://print`**) serta jaringan lokal (**`localhost`**, **`127.0.0.1`**, **`192.168.*`**, **`10.*`**) — sehingga **preview tab baru Web LIS (dengan variabel query `?id=...`), cetak PDF, laporan lokal alat, dan koneksi `UniversalPrinterServer` (`127.0.0.1:9191`) berjalan mulus tanpa membuka akses internet luar**.
3. **Tab `Optimasi & Utility` (Hemat RAM & Optimasi Printer — Auto Live Scan):**
   - Otomatis melakukan *Live Scan* setiap kali tab dibuka. Menyediakan 7 optimasi resmi Windows yang aman & reversibel (diterapkan ke `Service` & seluruh `Operator`):
     1. Matikan Animasi Jendela *(font tetap tajam)*
     2. Sembunyikan Kotak Pencarian Taskbar
     3. Matikan *News & Interests* (Win 10) / *Widgets* (Win 11)
     4. Matikan Pencarian Web / Bing di Start Menu
     5. Matikan Tips & Iklan Windows
     6. Matikan Xbox Game Bar & Game DVR
     7. **Optimasi Printer Jaringan:** matikan otomatis **`SNMP Status Enabled`** pada semua *Standard TCP/IP Printer Port* (`9100`/LAN) & **`Enable Bidirectional Support`** pada semua printer fisik/jaringan + restart `Spooler` otomatis (anti macet cetak jaringan).
4. **Tab `Firewall & SSH` dengan Preset Siap Centang & Tabel IP 1 Kolom:**
   - 8 preset siap centang (Blokir SMB `445`, Accurate `3050`, AnyDesk `7070`, Printer RAW `9100`, Printer LPD/IPP `515,631`, **Middleware Alat Hematologi/LIS `5100` arah `Both`**, SMB Out, Ping LAN), pop-up form Tambah/Edit lega dengan tabel IP 1 kolom tanpa koma, serta OpenSSH `CheckedListBox` khusus Role `Service`.
5. **Deteksi Auto-Update & Pratinjau Changelog (`version.json` & `CHANGELOG.md`):**
   - Saat GUI dibuka, otomatis mengecek pembaruan ke repo GitHub public (timeout cepat **3 detik**, TLS 1.2, tanpa butuh `git` di PC client), menampilkan **Changelog** langsung di GUI, menyediakan link unduh ZIP manual, dan memberi notifikasi ramah saat PC sedang offline.
6. **Jendela Responsif (`1080x740`, Resizable & Maximize) + Backup Fail-Safe (`backups/`) & Exact Restore:**
   - Backup lengkap (Registry `.reg` termasuk TCP/IP Printer Ports, Firewall `.wfw`, `sshd_config`, Defender & state JSON) wajib tercipta sebelum perubahan, dengan pemulihan 1 klik **Exact Restore Snapshot**.

---

## 2. SOP Tim IT — Penyiapan 2 Akun Bersih (`Service` & `Operator`)

Seluruh pembuatan dan penamaan akun dilakukan bersih di **Tab `Manajemen User`**:

### Jalur A — PC Baru (Install Windows dari Nol)
1. **Saat layar OOBE Windows (offline tanpa Microsoft Account):** langsung buat akun lokal pertama bernama **`Service`** (password standar Tim IT).
2. **Instal aplikasi kerja wajib** (login `Service`): driver, printer/scanner, **Accurate**, **Office 2021**, **AnyDesk**, **Google Chrome**, serta aplikasi divisi (misal **Mindray Hematologi** di Drive `D:\` atau **`UniversalPrinterServer.exe`** di `C:\Program Files\UniversalPrinterServer\`).
3. **Buka `Run_Security_GUI.bat`:**
   - Tab **`Manajemen User`**: klik **`+ Tambah User Baru`** → buat akun **`Operator`** (Role `Operator`).
   - Tab **`Whitelist App`**: tambahkan `.exe` khusus divisi via `Browse .exe` → `Simpan`.
   - Tab **`USB & Chrome`**: tambahkan domain Web LIS / aplikasi internal Anda ke `URL Allowlist` → `Simpan`.
   - Tab **`Firewall & SSH`**: centang preset sesuai ruangan (misal PC Lab: centang *Middleware Alat Hematologi / LIS* & edit port/IP alat).
   - Tab **`Hardening Utama`**: klik **`Terapkan Perubahan`** → **Yes**.
   - Tab **`Optimasi & Utility`**: klik **`Centang Semua (Hemat RAM)`** → **`Terapkan Optimasi`** → **Restart PC**.

### Jalur B — PC Lama (OS Sudah Ada, Tanpa Install Ulang)
1. Login dengan akun Administrator lokal yang sudah ada → buka **`Run_Security_GUI.bat`**.
2. Tab **`Manajemen User`**: **Rename** akun Administrator sekarang menjadi **`Service`** *(aman, data tetap utuh; catatan: jika masih memakai Microsoft Account, ubah dulu ke Local Account di Settings → Accounts → Your info)* → klik **`+ Tambah User Baru`** untuk membuat **`Operator`**.
3. Lanjutkan langkah penyesuaian tab & **`Terapkan Perubahan`** → **Restart PC**.

> **Verifikasi Akhir:** Login **`Service`** → bebas install `.exe`/`.msi` & bebas browsing semua situs (`chrome://policy` kosong). Login **`Operator`** → aplikasi kerja, Web LIS (termasuk preview tab baru & cetak), dan file PDF lokal berjalan normal; namun situs luar whitelist diblokir, install `.exe`/`.msi` di folder profil `Operator` ditolak Kernel SRP, dan CMD/Regedit/aplikasi luar whitelist diblokir.

---

## 3. Struktur Folder v2.2.3

```text
win-client-hardening/
├── Run_Security_GUI.bat                 # Satu-satunya launcher utama di root (auto-elevate -> GUI)
├── config.json                          # Template baseline default kantor (aman untuk Git public)
├── config.local.example.json            # Contoh file override lokal kantor
├── config.local.json                    # (Opsional, diabaikan Git) Override lokal PC/kantor
├── version.json                         # Manifest versi & highlights untuk Auto-Update Checker
├── CHANGELOG.md                         # Riwayat rilis & perubahan resmi
├── README.md                            # Dokumentasi lengkap, SOP Tim IT & panduan pengujian
│
├── cli/                                 # Launcher CLI lanjutan / darurat
│   ├── Run_CLI_Apply.bat                # Apply cepat via CLI (/dryrun, /replace, /nopause)
│   └── Run_Rollback.bat                 # Rollback via CLI (Auto Snapshot / /factory / /dryrun)
│
├── scripts/                             # Engine PowerShell 5.1 modular (komentar Bahasa Indonesia)
│   ├── gui.ps1                          # GUI WinForms v2.2.3 (8 Tab, Resizable & Maximizable)
│   ├── scan_system.ps1                  # Scanner kondisi aktual PC (Live State)
│   ├── snapshot_manager.ps1             # Backup lengkap Fail-Safe & Exact Restore
│   ├── user_manager.ps1                 # Manajemen User Lokal (Role Service/Operator + Anti-Lockout)
│   ├── apply_hardening.ps1              # Engine utama hardening & Kernel SRP khusus Operator
│   ├── usb_control.ps1                  # Kontrol USB Storage & HP/MTP
│   ├── chrome_policy.ps1                # Kebijakan Chrome & Edge (Per-Role Operator, Service Bebas)
│   ├── ssh_control.ps1                  # Pengamanan OpenSSH Server (Remote Service IT)
│   ├── utility_tweak.ps1                # 7 Optimasi Hemat RAM & Printer Jaringan (SNMP/BiDi)
│   ├── update_checker.ps1               # Deteksi versi terbaru & Changelog dari GitHub Public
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

## 4. Cara Mengembalikan Perubahan (Rollback)

- **Opsi Utama (Exact Restore):** Buka tab **`Backup & Rollback`** → pilih snapshot dari dropdown → klik **`Pulihkan ke Snapshot Terpilih`** untuk mengembalikan Registry, Firewall, `sshd_config`, Defender CFA, dan ExecutionPolicy persis seperti sebelumnya.
- **Opsi Cadangan (Reset Default Windows):** Jika folder `backups\` kosong atau ingin menyapu bersih seluruh kebijakan ke default standar Windows, klik **`Reset Total ke Default Windows`** di bagian bawah tab yang sama *(akun `Service` & `Operator` tidak dihapus otomatis)*.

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
