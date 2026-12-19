@echo off
setlocal
title Windows Client Security Hardening v2.0 - CLI Mode

:: ============================================================================
:: Launcher Mode Cepat Tanpa GUI (Folder cli\ - membaca config.json + config.local.json)
:: Opsi parameter:
::   /dryrun   -> Menjalankan Mode Simulasi tanpa mengubah sistem
::   /replace  -> Gunakan mode Replace untuk daftar Chrome/Firewall (default: Merge)
::   /nopause  -> Langsung tutup jendela setelah selesai (untuk deployment massal)
:: ============================================================================

:: 1. Auto-elevasi Run as Administrator
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Meminta hak akses Administrator...
    if "%~1"=="" (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    )
    exit /b
)

:: 2. Resolusi folder root toolkit (1 tingkat di atas folder cli\)
for %%I in ("%~dp0..") do set "ROOT_DIR=%%~fI"
set "SCRIPT_PATH=%ROOT_DIR%\scripts\apply_hardening.ps1"
set "CONFIG_PATH=%ROOT_DIR%\config.json"

if not exist "%SCRIPT_PATH%" (
    echo [ERROR] File engine tidak ditemukan: "%SCRIPT_PATH%"
    pause
    exit /b 1
)

:: 3. Parse argumen opsional
set "PS_DRY="
set "LIST_MODE=Merge"
set "DO_PAUSE=1"

for %%A in (%*) do (
    if /i "%%~A"=="/dryrun"  set "PS_DRY=-DryRun"
    if /i "%%~A"=="-dryrun"  set "PS_DRY=-DryRun"
    if /i "%%~A"=="/replace" set "LIST_MODE=Replace"
    if /i "%%~A"=="/nopause" set "DO_PAUSE=0"
)

echo ============================================================================
echo   WINDOWS 10/11 CLIENT SECURITY HARDENING TOOLKIT v2.0 (MODE CLI)
echo   Konfigurasi : %CONFIG_PATH%
echo   Mode Daftar : %LIST_MODE% (Backup otomatis disimpan ke folder backups\)
if defined PS_DRY echo   MODE AKTIF  : SIMULASI (DRY-RUN) - TIDAK ADA PERUBAHAN SISTEM
echo ============================================================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_PATH%" -ConfigPath "%CONFIG_PATH%" -ListApplyMode "%LIST_MODE%" %PS_DRY%
set "EXIT_CODE=%errorlevel%"

echo.
if %EXIT_CODE% equ 0 (
    echo [SELESAI] Proses hardening selesai. Cek folder 'logs' dan 'backups'.
) else (
    echo [PERINGATAN] Proses berhenti dengan kode keluar: %EXIT_CODE%.
)

if "%DO_PAUSE%"=="1" (
    echo.
    pause
)

endlocal
exit /b %EXIT_CODE%

