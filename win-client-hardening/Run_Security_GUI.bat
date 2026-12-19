@echo off
setlocal
title Windows Client Security Hardening Toolkit v2.0

:: ============================================================================
:: Launcher Utama GUI v2.0 (Satu-satunya pintu masuk di root folder)
:: Otomatis Elevasi Run as Administrator -> Membuka GUI WinForms (-STA)
:: Kompatibel dengan Windows 10/11 (Pro & Home) & Windows PowerShell 5.1
:: ============================================================================

:: 1. Periksa hak akses Administrator
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Meminta hak akses Administrator untuk membuka Security Hardening GUI v2.0...
    if "%~1"=="" (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    )
    exit /b
)

:: 2. Pastikan file skrip GUI tersedia
set "SCRIPT_PATH=%~dp0scripts\gui.ps1"
if not exist "%SCRIPT_PATH%" (
    echo [ERROR] File tidak ditemukan: "%SCRIPT_PATH%"
    pause
    exit /b 1
)

:: 3. Jalankan GUI WinForms dalam mode -STA (wajib untuk WinForms di PowerShell 5.1)
::    Gunakan parameter /debug jika teknisi ingin melihat jendela konsol PowerShell.
if /i "%~1"=="/debug" (
    powershell -NoProfile -ExecutionPolicy Bypass -STA -File "%SCRIPT_PATH%"
    pause
) else (
    start "" powershell -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%SCRIPT_PATH%"
)

endlocal
exit /b 0

