@echo off
setlocal
title Windows Client Security Hardening v2.0 - Safe Rollback (CLI)

:: ============================================================================
:: Launcher Safe Rollback Darurat via CLI (Folder cli\)
:: Secara default (Mode Auto), jika ada backup di folder backups\ maka akan
:: memulihkan Exact Snapshot terbaru. Jika belum ada, mereset ke default Windows.
::
:: Opsi parameter:
::   /factory  -> Paksa Reset Total ke default standar Windows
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

:: 2. Resolusi folder root toolkit (1 tingkat di atas folder cli\)
for %%I in ("%~dp0..") do set "ROOT_DIR=%%~fI"
set "SCRIPT_PATH=%ROOT_DIR%\scripts\rollback.ps1"
set "CONFIG_PATH=%ROOT_DIR%\config.json"

if not exist "%SCRIPT_PATH%" (
    echo [ERROR] File rollback tidak ditemukan: "%SCRIPT_PATH%"
    pause
    exit /b 1
)

set "RB_MODE=Auto"
set "PS_DRY="
set "SKIP_CONFIRM=0"
set "DO_PAUSE=1"

for %%A in (%*) do (
    if /i "%%~A"=="/factory" set "RB_MODE=FactoryReset"
    if /i "%%~A"=="/dryrun"  set "PS_DRY=-DryRun"
    if /i "%%~A"=="-dryrun"  set "PS_DRY=-DryRun"
    if /i "%%~A"=="/force"   set "SKIP_CONFIRM=1"
    if /i "%%~A"=="/nopause" set "DO_PAUSE=0"
)

echo ============================================================================
echo   WINDOWS 10/11 CLIENT SECURITY HARDENING v2.0 - SAFE ROLLBACK (CLI)
echo ============================================================================
echo Mode Pemulihan : %RB_MODE%
echo   - Auto         : Pulihkan Exact Snapshot terbaru di backups\ (jika ada)
echo   - FactoryReset : Reset total seluruh kebijakan ke default Windows
echo Catatan: Akun lokal Admin ^& Operator TIDAK dihapus otomatis.
if defined PS_DRY echo MODE AKTIF: SIMULASI (DRY-RUN) - Tidak ada perubahan sistem.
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
powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_PATH%" -Mode "%RB_MODE%" -ConfigPath "%CONFIG_PATH%" %PS_DRY%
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

