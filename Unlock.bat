@echo off
:: Auto elevate to Administrator (quote-safe via environment variables)
net session >nul 2>&1
if %errorlevel% neq 0 (
    set "_SELF=%~f0"
    if "%~1"=="" (
        powershell -NoProfile -Command "Start-Process -FilePath $env:_SELF -Verb RunAs"
    ) else (
        set "_ARGS=%*"
        powershell -NoProfile -Command "Start-Process -FilePath $env:_SELF -ArgumentList $env:_ARGS -Verb RunAs"
    )
    exit /b
)

set "SILENT_FLAG="
set "PIN_VAL="

:parse_args
if "%~1"=="" goto run_unlock
if /i "%~1"=="-Silent" set "SILENT_FLAG=-Silent" & shift & goto parse_args
if /i "%~1"=="-Pin" (
    if "%~2"=="" goto bad_arg
    if /i "%~2"=="-Silent" goto bad_arg
    if /i "%~2"=="-Pin" goto bad_arg
    set "PIN_VAL=%~2"
    shift
    shift
    goto parse_args
)
:bad_arg
echo.
echo  [GAGAL] Argumen tidak valid atau tidak lengkap: "%~1"
echo  Cara pakai: Unlock.bat [-Pin kode] [-Silent]
echo.
if "%SILENT_FLAG%"=="" pause
exit /b 1

:run_unlock
if "%SILENT_FLAG%"=="" (
    title USB Lock Management
    mode con: cols=82 lines=24
    color 0A
    cls
)

set "_EXE=%~dp0dist\USB Lock Management.exe"
if not exist "%_EXE%" if exist "%ProgramFiles%\USB Lock Management\USB Lock Management.exe" set "_EXE=%ProgramFiles%\USB Lock Management\USB Lock Management.exe"
if exist "%_EXE%" (
    if "%PIN_VAL%"=="" (
        "%_EXE%" Unlock %SILENT_FLAG%
    ) else (
        "%_EXE%" Unlock -Pin "%PIN_VAL%" %SILENT_FLAG%
    )
    set "EXIT_CODE=%errorlevel%"
) else (
    echo  [GAGAL] USB Lock Management.exe tidak ditemukan.
    echo  Jalankan Build-Exe.bat terlebih dahulu untuk mengompilasi dist\USB Lock Management.exe.
    set "EXIT_CODE=1"
)

if "%SILENT_FLAG%"=="" (
    echo.
    pause
)
exit /b %EXIT_CODE%
