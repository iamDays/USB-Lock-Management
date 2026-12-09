@echo off
:: Auto elevate to Administrator (quote-safe)
net session >nul 2>&1
if %errorlevel% neq 0 (
    set "_SELF=%~f0"
    powershell -NoProfile -Command "Start-Process -FilePath $env:_SELF -Verb RunAs"
    exit /b
)

title USB Lock Management
mode con: cols=86 lines=32
color 0E
cls

set "_EXE=%~dp0dist\USB Lock Management.exe"
if not exist "%_EXE%" if exist "%ProgramFiles%\USB Lock Management\USB Lock Management.exe" set "_EXE=%ProgramFiles%\USB Lock Management\USB Lock Management.exe"
if exist "%_EXE%" (
    "%_EXE%" Status
) else (
    echo  [GAGAL] USB Lock Management.exe tidak ditemukan.
    echo  Jalankan Build-Exe.bat terlebih dahulu untuk mengompilasi dist\USB Lock Management.exe.
)
echo.
pause
