@echo off
setlocal
title Windows Client Security Hardening - Safe Rollback

:: ============================================================================
:: Launcher Safe Rollback (Mengembalikan semua pengaturan ke default Windows)
:: Opsi parameter:
::   /dryrun   -> Simulasi rollback tanpa mengubah sistem
::   /force    -> Lewati pertanyaan konfirmasi Y/N
::   /nopause  -> Tutup otomatis setelah selesai
:: ============================================================================

:: 1. Auto-elevasi Run as Administrator
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Meminta hak akses Administrator untuk menjalankan Rollback...
    if "%~1"=="" (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    )
    exit /b
)

set "SCRIPT_PATH=%~dp0scripts\rollback.ps1"
set "CONFIG_PATH=%~dp0config.json"

if not exist "%SCRIPT_PATH%" (
    echo [ERROR] File rollback tidak ditemukan: "%SCRIPT_PATH%"
    pause
    exit /b 1
)

set "PS_EXTRA="
set "SKIP_CONFIRM=0"
set "DO_PAUSE=1"

for %%A in (%*) do (
    if /i "%%~A"=="/dryrun"  set "PS_EXTRA=-DryRun"
    if /i "%%~A"=="-dryrun"  set "PS_EXTRA=-DryRun"
    if /i "%%~A"=="/force"   set "SKIP_CONFIRM=1"
    if /i "%%~A"=="/nopause" set "DO_PAUSE=0"
)

echo ============================================================================
echo   WINDOWS 10/11 CLIENT SECURITY HARDENING - SAFE ROLLBACK
echo ============================================================================
echo Proses ini akan mengembalikan:
echo   - USB Storage (Aktif kembali / Default Windows)
echo   - Kebijakan Google Chrome (Dihapus)
echo   - OpenSSH Server (Blok config dihapus, layanan sshd dihentikan)
echo   - Windows Script Host / WSH (Aktif kembali)
echo   - UAC, Office 2021 Macro Policy, AutoRun, LLMNR
echo   - Defender Controlled Folder Access ^& Aturan Firewall buatan toolkit
echo.
echo Catatan: Akun lokal 'Operator' TIDAK dihapus otomatis demi keamanan data.
if defined PS_EXTRA echo MODE AKTIF: SIMULASI (DRY-RUN) - Tidak ada perubahan sistem.
echo.

if "%SKIP_CONFIRM%"=="0" (
    set /p "CONFIRM=Lanjutkan proses Rollback sekarang? (Y/N): "
    if /i not "%CONFIRM%"=="Y" (
        echo Proses Rollback dibatalkan oleh pengguna.
        if "%DO_PAUSE%"=="1" pause
        exit /b 0
    )
)

echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_PATH%" -ConfigPath "%CONFIG_PATH%" %PS_EXTRA%
set "EXIT_CODE=%errorlevel%"

echo.
if %EXIT_CODE% equ 0 (
    echo [SELESAI] Rollback berhasil dijalankan. Disarankan restart komputer.
) else (
    echo [PERINGATAN] Rollback selesai dengan kode keluar: %EXIT_CODE%.
)

if "%DO_PAUSE%"=="1" (
    echo.
    pause
)

endlocal
exit /b %EXIT_CODE%
