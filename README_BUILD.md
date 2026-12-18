# Project Specification: Windows 10/11 Client Security Hardening Toolkit

## 1. Tujuan Proyek
Membangun paket skrip keamanan dasar (*baseline security hardening*) yang modular, mudah dibaca tim teknisi, aman untuk diuji di **VirtualBox**, dan mendukung **Windows 10/11 (Pro & Home)** untuk komputer *client* kantor (dikecualikan untuk server).

Fokus utama:
- Mencegah risiko *ransomware* dan eksekusi file/skrip sembarangan.
- Membatasi akun **Operator** (Standard User, dilarang instalasi aplikasi).
- Manajemen **USB Storage** (*Enable/Disable* fleksibel).
- Kebijakan **Google Chrome** (whitelist/blocklist URL & ekstensi).
- **Edition-aware**: Otomatis mendeteksi Windows Pro vs. Home agar tidak terjadi *error*.
- **Safe Rollback**: Menyediakan mekanisme mengembalikan pengaturan ke semula (*revert*).

---

## 2. Arsitektur & Struktur File Repository
Buat struktur folder dan file berikut secara rapi dan gunakan komentar berbahasa Indonesia yang jelas di dalam skrip:

```text
win-client-hardening/
├── Run_Security_GUI.bat      # Launcher utama (auto elevate Run as Administrator -> buka GUI)
├── Run_CLI_Apply.bat         # Launcher opsional mode cepat tanpa GUI (pakai config.json)
├── Run_Rollback.bat          # Launcher untuk mengembalikan semua setting ke default
├── config.json               # Satu sumber kebenaran (whitelist app, URL Chrome, setting USB, dll)
├── README.md                 # Dokumentasi penggunaan & panduan troubleshooting untuk teknisi
├── scripts/
│   ├── gui.ps1               # Antarmuka desktop ringan (PowerShell + WinForms)
│   ├── apply_hardening.ps1   # Engine utama (modular per fungsi, baca config.json)
│   ├── usb_control.ps1       # Fungsi khusus Enable/Disable USBSTOR
│   ├── chrome_policy.ps1     # Fungsi khusus Google Chrome Registry Policy
│   └── rollback.ps1          # Engine pemulihan (revert Registry, Firewall, WSH, USB, Chrome)
└── logs/                     # Folder output otomatis untuk mencatat log eksekusi (audit trail)