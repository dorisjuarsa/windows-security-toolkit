@echo off
setlocal
title Windows Client Security Hardening - CLI Mode

:: ============================================================================
:: Launcher Mode Cepat Tanpa GUI (Membaca langsung dari config.json)
:: Opsi parameter:
::   /dryrun   -> Menjalankan Mode Simulasi tanpa mengubah sistem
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

set "SCRIPT_PATH=%~dp0scripts\apply_hardening.ps1"
set "CONFIG_PATH=%~dp0config.json"

if not exist "%SCRIPT_PATH%" (
    echo [ERROR] File engine tidak ditemukan: "%SCRIPT_PATH%"
    pause
    exit /b 1
)

:: 2. Parse argumen opsional (/dryrun dan /nopause)
set "PS_EXTRA="
set "DO_PAUSE=1"

for %%A in (%*) do (
    if /i "%%~A"=="/dryrun"  set "PS_EXTRA=-DryRun"
    if /i "%%~A"=="-dryrun"  set "PS_EXTRA=-DryRun"
    if /i "%%~A"=="/nopause" set "DO_PAUSE=0"
)

echo ============================================================================
echo   WINDOWS 10/11 CLIENT SECURITY HARDENING TOOLKIT (MODE CLI)
echo   Konfigurasi: %CONFIG_PATH%
if defined PS_EXTRA echo   MODE AKTIF : SIMULASI (DRY-RUN) - TIDAK ADA PERUBAHAN SISTEM
echo ============================================================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_PATH%" -ConfigPath "%CONFIG_PATH%" %PS_EXTRA%
set "EXIT_CODE=%errorlevel%"

echo.
if %EXIT_CODE% equ 0 (
    echo [SELESAI] Proses hardening selesai. Periksa folder 'logs' untuk audit log.
) else (
    echo [PERINGATAN] Proses berhenti dengan kode keluar: %EXIT_CODE%.
)

if "%DO_PAUSE%"=="1" (
    echo.
    pause
)

endlocal
exit /b %EXIT_CODE%
