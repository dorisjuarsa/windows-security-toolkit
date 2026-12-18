# Windows 10/11 Client Security Hardening Toolkit

Paket skrip *baseline security hardening* yang modular, kompatibel penuh dengan **Windows PowerShell 5.1**, aman diuji di **VirtualBox**, dan mendukung **Windows 10/11 edisi Pro maupun Home** (*edition-aware*) khusus untuk PC *client* kantor (otomatis menolak Windows Server).

---

## 1. Fitur Utama

1. **Edition-Aware (Windows 10/11 Pro & Home)**
   - Otomatis mendeteksi edisi Windows (`Core*` = Home vs `Professional/Enterprise/Education` = Pro+).
   - Pada Windows Home, fitur yang khusus Pro/Enterprise (seperti `gpupdate` dan aturan Defender ASR tertentu) dilewati secara aman tanpa error, sementara seluruh kebijakan Registry, Firewall, Defender CFA, USB, dan Chrome tetap berjalan penuh.
   - Otomatis menolak eksekusi pada Windows Server (`ProductType != 1`).
2. **Provisioning Akun Kantor (`ITAdmin` & `Operator`) + UAC**
   - **Aman untuk master clone VirtualBox:** Akun pribadi bawaan VM yang sedang Anda pakai login **tidak disentuh/tidak diubah**.
   - Otomatis membuat akun **`ITAdmin`** (tampilan `IT Administrator`, grup `Administrators`) dan akun **`Operator`** (tampilan `Operator Kantor`, grup `Users` / Standard User) dengan deteksi SID grup lokal (aman untuk Windows EN & ID).
   - **Zero Hardcoded Password:** Tidak ada password yang ditulis di `.ps1` maupun `config.json`. Jika `ITAdmin` atau `Operator` belum ada, GUI memunculkan dialog input password bertanda bintang (`****`) dan CLI meminta input aman (`Read-Host -AsSecureString`).
   - Menutup celah `AlwaysInstallElevated = 0`, menerapkan `DisableMSI = 1` bagi pengguna non-admin, memperketat UAC di *Secure Desktop*, serta memblokir **Command Prompt (`DisableCMD`)** & **Registry Editor (`DisableRegistryTools`)** + menampilkan ekstensi file khusus pada profil akun **`Operator`** (akun `ITAdmin` tetap bebas).
3. **Anti-Ransomware, Blokir `.exe` Downloads/AppData (SRP), Auto Screen Lock & Kunci ACL**
   - Menonaktifkan **Windows Script Host (WSH)** untuk memblokir eksekusi `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.wsh`.
   - Menerapkan **Software Restriction Policies (SRP)** khusus non-Admin (`PolicyScope = 1`) untuk memblokir eksekusi `.exe`/`.msi`/`.bat`/`.cmd`/`.ps1` portable/unduhan di `Downloads`, `Desktop`, `AppData`, dan `Temp` (aplikasi resmi di `C:\Program Files` & shortcut `.lnk` tetap jalan normal).
   - Mengaktifkan **Auto Screen Lock** setelah idle 10 menit (`InactivityTimeoutSecs = 600`) dan mengunci **NTFS ACL folder toolkit** hanya untuk `SYSTEM` & `Administrators` (`Operator` mendapat *Access Denied*).
   - Menonaktifkan **SMBv1**, **AutoRun/AutoPlay**, dan **LLMNR**; menampilkan ekstensi file di Explorer agar ekstensi ganda (`.pdf.exe`) mudah dikenali.
   - Menerapkan keamanan Macro & Protected View untuk **Microsoft Office 2021** (Word, Excel, PowerPoint): memblokir macro dari internet namun tetap mengizinkan macro lokal dengan notifikasi (`vbawarnings = 2`) agar file template Excel/Accurate tetap lancar.
   - Mengaktifkan **Windows Defender PUA Protection** & **Controlled Folder Access (CFA)** serta otomatis mendaftarkan *whitelist* aplikasi kantor (**Accurate**, **Office 2021**, **AnyDesk**).
4. **Windows Firewall Terkontrol + Custom IP & Port Whitelist**
   - Mengaktifkan Firewall pada semua profil (`Domain`, `Private`, `Public`) dengan *Inbound Block / Outbound Allow*.
   - Memblokir port inbound **SMB 445** (mencegah penyebaran ransomware antar-PC), sambil mengizinkan port **Accurate Firebird (TCP 3050)** dan **AnyDesk (TCP/UDP 7070)**.
   - Mendukung daftar **Custom IP & Port Whitelist (`firewall.custom_rules`)** yang bisa ditambah/hapus langsung lewat GUI (tab **Firewall & OpenSSH**) maupun `config.local.json` (misal IP Server Ubuntu Samba, server database Accurate, printer jaringan, atau aplikasi internal).
   - Semua aturan buatan toolkit ditandai dengan grup `WinClientHardening` agar rollback sangat bersih.
5. **Manajemen USB Storage & Transfer File HP/MTP Fleksibel (`Disable` / `ReadOnly` / `Enable`)**
   - Mengontrol flashdisk & HDD eksternal melalui `USBSTOR`, `StorageDevicePolicies\WriteProtect`, dan `RemovableStorageDevices`, serta memblokir transfer file ke/dari HP Android/iPhone via kabel USB (**WPD/MTP**) sementara pengisian daya (*charging*) tetap berfungsi.
   - **Keyboard, mouse, printer, dan barcode scanner USB tetap berfungsi normal.**
6. **Kebijakan Browser Google Chrome & Microsoft Edge (Registry Policy)**
   - Otomatis menyelaraskan kebijakan yang sama ke **Google Chrome** dan **Microsoft Edge** (`apply_to_edge_also: true`) agar operator tidak bisa *bypass* lewat Edge bawaan Windows.
   - Mendukung mode `blacklist_specific` (default: blokir situs berisiko/medsos/file-sharing) maupun `whitelist_only` (blokir `*`, hanya izinkan `url_allowlist`).
   - Sudah berisi default `url_allowlist` untuk **Accurate Online**, **Office/Microsoft**, **AnyDesk**, **Pajak**, dan jaringan lokal (`192.168.*`, `10.*`).
   - Memblokir seluruh ekstensi tidak terdaftar (`*`), mengaktifkan Safe Browsing & Download Restrictions, serta menonaktifkan Incognito, Guest Mode, DevTools, dan Password Manager.
7. **OpenSSH Server Terkendali (Remote Admin IT via SSH/SCP)**
   - Otomatis memasang & mengaktifkan fitur resmi Windows **OpenSSH Server** (`OpenSSH.Server~~~~0.0.1.0`, berjalan di Windows 10/11 **Home & Pro**) serta mengatur default shell ke PowerShell.
   - Hanya mengizinkan login SSH untuk akun **`ITAdmin`** (`AllowUsers itadmin` huruf kecil sesuai standar Win32-OpenSSH); akun **`Operator` otomatis ditolak**.
   - Default ideal untuk mulai praktik: **Password + SSH Key** aktif dan Firewall TCP 22 dibatasi ke **`LocalSubnet`**. Untuk produksi paling aman, cukup isi `authorized_public_keys` di `config.json`, ubah `allow_password_auth: false` (dilengkapi pengaman anti-lockout), dan batasi `allowed_sources` ke IP Server Ubuntu/PC IT saja.
8. **Safe Rollback & Audit Trail**
   - Sebelum menerapkan hardening, toolkit membuat backup Registry otomatis (`logs\backup_YYYYMMDD_HHMMSS\`), backup `sshd_config`, dan mencoba membuat System Restore Point.
   - Semua aktivitas dicatat di `logs\hardening_*.log` dan `logs\rollback_*.log`.
9. **Konfigurasi Dual JSON (`config.json` + `config.local.json`) — Aman untuk Repo Git Public**
   - `config.json` berperan sebagai template default yang aman di-push ke Git.
   - `config.local.json` (otomatis diabaikan di `.gitignore`) menyimpan override khusus kantor Anda (daftar IP/Port whitelist, IP Server Ubuntu, IP whitelist SSH, SSH Public Key, URL Chrome custom).
   - Saat dijalankan, toolkit otomatis menggabungkan (*deep-merge*) `config.local.json` di atas `config.json`, dan seluruh tombol **Simpan ke config.local.json** di GUI menulis ke file lokal sehingga `git pull` tidak pernah konflik dan data internal tidak bocor ke GitHub.

---

## 2. Struktur Folder

```text
win-client-hardening/
├── Run_Security_GUI.bat      # Launcher utama GUI (otomatis Run as Administrator)
├── Run_CLI_Apply.bat         # Launcher CLI cepat tanpa GUI (membaca config.json)
├── Run_Rollback.bat          # Launcher pemulihan ke default Windows
├── config.json               # Konfigurasi default/template (aman untuk repo Git public)
├── config.local.example.json # Contoh override lokal kantor (salin ke config.local.json)
├── config.local.json         # (Opsional, diabaikan Git) Override khusus kantor (IP/Port, SSH Key, URL)
├── README.md                 # Dokumentasi penggunaan & troubleshooting teknisi
├── scripts/
│   ├── gui.ps1               # Antarmuka desktop ringan (PowerShell 5.1 + WinForms)
│   ├── apply_hardening.ps1   # Engine utama hardening modular
│   ├── usb_control.ps1       # Modul kontrol USB Storage (Disable/ReadOnly/Enable)
│   ├── chrome_policy.ps1     # Modul Google Chrome Registry Policy
│   ├── ssh_control.ps1       # Modul OpenSSH Server (Remote Admin IT via SSH/SCP)
│   └── rollback.ps1          # Engine pemulihan (Safe Rollback)
└── logs/                     # Output otomatis log audit & backup Registry (.reg)
```

---

## 3. Matriks Dukungan Windows Pro vs Home

| Fitur | Windows 10/11 Pro/Ent | Windows 10/11 Home |
| :--- | :---: | :---: |
| Akun Operator (Standard User) & UAC | Didukung | Didukung |
| Blokir WSH, SMBv1, AutoRun, LLMNR | Didukung | Didukung |
| Kebijakan Macro Office 2021 | Didukung | Didukung |
| Windows Defender PUA & Controlled Folder Access | Didukung | Didukung |
| Defender Attack Surface Reduction (ASR) | Didukung (Default: `AuditMode`) | Dilewati otomatis dengan aman |
| Windows Firewall + Whitelist Accurate/AnyDesk | Didukung | Didukung |
| Kontrol USB (`Disable` / `ReadOnly` / `Enable`) | Didukung (`USBSTOR` + GPO) | Didukung (`USBSTOR` + `WriteProtect`) |
| Google Chrome Registry Policy | Didukung | Didukung |
| OpenSSH Server (Remote Admin IT) | Didukung | Didukung |
| `gpupdate /force` | Dijalankan | Dilewati otomatis dengan aman |

---

## 4. Cara Menjalankan

### A. Mode GUI (Disarankan untuk Teknisi)
1. Salin folder `win-client-hardening` ke komputer target (misal `C:\Tools\win-client-hardening`).
2. Sesuaikan `config.json` bila diperlukan (misalnya nama akun `ITAdmin`/`Operator`, path Accurate jika berbeda, atau daftar situs Chrome). Password **tidak** perlu ditulis di `config.json`.
3. Klik dua kali **`Run_Security_GUI.bat`** lalu klik **Yes** pada prompt UAC.
4. Di tab **Hardening Utama**:
   - Centang **Mode Simulasi (Dry-Run)** jika ingin menguji terlebih dahulu tanpa mengubah sistem.
   - Klik **Terapkan Hardening**; jika akun `ITAdmin` atau `Operator` belum ada di PC, akan muncul dialog input password interaktif (`****`). Pantau progres secara *real-time* di tab **Log Eksekusi**.
5. Untuk perubahan cepat USB Storage atau daftar URL Chrome, gunakan tab **Kontrol USB & Chrome**.

### B. Mode CLI Cepat (Tanpa GUI)
- **Simulasi (Dry-Run):**
  ```bat
  Run_CLI_Apply.bat /dryrun
  ```
- **Terapkan langsung sesuai `config.json`:**
  ```bat
  Run_CLI_Apply.bat
  ```
- **Deployment otomatis tanpa jeda pause:**
  ```bat
  Run_CLI_Apply.bat /nopause
  ```

### C. Menjalankan Modul USB atau Chrome Secara Mandiri (PowerShell Admin)
```powershell
# Kontrol USB Storage
.\scripts\usb_control.ps1 -Action Status
.\scripts\usb_control.ps1 -Action Disable
.\scripts\usb_control.ps1 -Action ReadOnly
.\scripts\usb_control.ps1 -Action Enable

# Kebijakan Google Chrome
.\scripts\chrome_policy.ps1 -Action Status
.\scripts\chrome_policy.ps1 -Action Apply
.\scripts\chrome_policy.ps1 -Action Revert

# Kontrol OpenSSH Server (Remote Admin IT)
.\scripts\ssh_control.ps1 -Action Status
.\scripts\ssh_control.ps1 -Action Apply
.\scripts\ssh_control.ps1 -Action Disable
```

### D. Mengembalikan Semua Pengaturan (Safe Rollback)
- Klik dua kali **`Run_Rollback.bat`** (ketik `Y` untuk konfirmasi), **atau** klik tombol **Kembalikan Default (Rollback)** di GUI.
- Untuk simulasi rollback tanpa mengubah sistem: `Run_Rollback.bat /dryrun`.
- *Catatan:* Akun lokal `Operator` tidak dihapus otomatis demi melindungi dokumen pengguna. Jika ingin menghapusnya juga, jalankan:
  ```powershell
  .\scripts\rollback.ps1 -RemoveOperatorAccount
  ```

---

## 5. Panduan Uji Coba Aman di VirtualBox

1. **Buat Snapshot VirtualBox** sebelum memulai (misal nama snapshot: `Clean-Before-Hardening`).
2. Salin folder `win-client-hardening` ke dalam VM (Windows 10/11 Home atau Pro).
3. Jalankan **`Run_Security_GUI.bat`** dan pastikan header menampilkan:
   - Edisi OS yang tepat (`Home` atau `Pro/Enterprise/Education`)
   - Label `[VirtualBox Terdeteksi]`
   - Status akses `Administrator`
4. **Uji Mode Simulasi (Dry-Run):**
   - Centang `Mode Simulasi (Dry-Run)` lalu klik **Terapkan Hardening**.
   - Verifikasi tidak ada error merah di tab **Log Eksekusi** dan tidak ada perubahan permanen.
5. **Uji Penerapan Penuh:**
   - Hapus centang `Mode Simulasi (Dry-Run)` lalu klik **Terapkan Hardening**.
   - Restart VM atau Log-off lalu uji setiap komponen:
     - **WSH:** Buat file `test.vbs` berisi `MsgBox "Halo"`, klik dua kali -> harus muncul pesan diblokir administrator.
     - **Google Chrome:** Buka `chrome://policy`, klik **Reload policies** -> pastikan `URLAllowlist`, `URLBlocklist`, dan `ExtensionInstallBlocklist` muncul. Coba buka `facebook.com` (diblokir) vs `accurate.id` (diizinkan).
     - **USB Storage:** Pasang USB virtual/flashdisk di VirtualBox -> tidak terbaca di mode `Disable`, atau tidak bisa copy file ke flashdisk di mode `ReadOnly`. Mouse/keyboard tetap normal.
     - **Akun Operator:** Login sebagai `Operator` -> coba jalankan installer `.exe`/`.msi` -> harus meminta password Administrator (UAC).
     - **OpenSSH Server:** Dari host Linux / Server Ubuntu jalankan `ssh itadmin@<IP-VM>` -> harus berhasil masuk PowerShell. Coba `ssh operator@<IP-VM>` -> harus ditolak.
     - **Aplikasi Kantor:** Pastikan Accurate, Office 2021, dan AnyDesk tetap berjalan normal.
6. **Uji Rollback:**
   - Login kembali sebagai Administrator, jalankan **`Run_Rollback.bat`**, restart VM, lalu verifikasi `test.vbs`, `chrome://policy`, dan USB Storage kembali ke kondisi semula.

---

## 6. Panduan Troubleshooting Teknisi

- **Accurate Desktop tidak dapat terhubung ke server database:**
  - Pastikan port server Firebird adalah `3050` (default). Jika kantor memakai port khusus, tambahkan aturan Firewall port tersebut atau pastikan jaringan VM/PC terdeteksi sebagai profil `Private` / `Domain` (bukan `Public`).
  - Jika path instalasi Accurate berbeda (misal `D:\ACCURATE5\Accurate.exe`), tambahkan path tersebut ke `whitelisted_apps` di `config.json` lalu terapkan ulang.
- **Excel/Word menampilkan peringatan saat membuka file macro internal:**
  - Secara default `vba_warnings_level = 2` (nonaktif dengan tombol *Enable Content*). Macro dari file lokal kantor tetap dapat diaktifkan dengan klik *Enable Content*, sedangkan macro dari file unduhan internet diblokir otomatis (`block_macros_from_internet = true`).
- **Teknisi perlu menyalin data lewat flashdisk sementara:**
  - Buka `Run_Security_GUI.bat` -> tab **Kontrol USB & Chrome** -> klik **Aktifkan USB (Enable)** (atau **Mode Hanya Baca**). Setelah selesai, klik kembali **Blokir USB (Disable)**.
- **Perlu mengizinkan ekstensi Chrome tertentu (misal ekstensi printer/pajak):**
  - Cari Extension ID di Chrome Web Store (32 karakter huruf kecil pada URL toko ekstensi), masukkan ke array `extension_allowlist` di `config.json`, lalu jalankan **Terapkan Kebijakan Chrome**.
- **Controlled Folder Access (CFA) gagal diaktifkan:**
  - Kemungkinan komputer memakai antivirus pihak ketiga (sehingga Windows Defender nonaktif) atau *Tamper Protection* aktif di Windows Security. Ini tidak fatal dan tercatat sebagai `[WARN]` di file log.
- **GUI tidak muncul saat klik `Run_Security_GUI.bat`:**
  - Jalankan dari Command Prompt dengan mode debug: `Run_Security_GUI.bat /debug` agar pesan error PowerShell terlihat di layar konsol.
