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

set "LOCK_MODE=Full"
set "SILENT_FLAG="
set "PIN_VAL="

:parse_args
if "%~1"=="" goto validate_mode
if /i "%~1"=="Full"     set "LOCK_MODE=Full" & shift & goto parse_args
if /i "%~1"=="Safe"     set "LOCK_MODE=Safe" & shift & goto parse_args
if /i "%~1"=="ReadOnly" set "LOCK_MODE=ReadOnly" & shift & goto parse_args
if /i "%~1"=="-Silent"  set "SILENT_FLAG=-Silent" & shift & goto parse_args
if /i "%~1"=="-Mode" (
    if "%~2"=="" goto bad_arg
    if /i "%~2"=="-Pin" goto bad_arg
    if /i "%~2"=="-Silent" goto bad_arg
    if /i "%~2"=="-Mode" goto bad_arg
    set "LOCK_MODE=%~2"
    shift
    shift
    goto parse_args
)
if /i "%~1"=="-Pin" (
    if "%~2"=="" goto bad_arg
    if /i "%~2"=="-Silent" goto bad_arg
    if /i "%~2"=="-Mode" goto bad_arg
    if /i "%~2"=="-Pin" goto bad_arg
    set "PIN_VAL=%~2"
    shift
    shift
    goto parse_args
)
:bad_arg
echo.
echo  [GAGAL] Argumen tidak valid atau tidak lengkap: "%~1"
echo  Cara pakai: Lock.bat [-Mode Full^|Safe^|ReadOnly] [-Pin kode] [-Silent]
echo.
if "%SILENT_FLAG%"=="" pause
exit /b 1

:validate_mode
if /i "%LOCK_MODE%"=="Full"     goto run_lock
if /i "%LOCK_MODE%"=="Safe"     goto run_lock
if /i "%LOCK_MODE%"=="ReadOnly" goto run_lock
echo.
echo  [GAGAL] Mode tidak dikenal: "%LOCK_MODE%"
echo  Cara pakai: Lock.bat [-Mode Full^|Safe^|ReadOnly] [-Pin kode] [-Silent]
echo.
if "%SILENT_FLAG%"=="" pause
exit /b 1

:run_lock
if "%SILENT_FLAG%"=="" (
    title USB Lock Management
    mode con: cols=82 lines=24
    color 0C
    cls
)

set "_EXE=%~dp0dist\USB Lock Management.exe"
if not exist "%_EXE%" if exist "%ProgramFiles%\USB Lock Management\USB Lock Management.exe" set "_EXE=%ProgramFiles%\USB Lock Management\USB Lock Management.exe"
if exist "%_EXE%" (
    if "%PIN_VAL%"=="" (
        "%_EXE%" Lock -Mode "%LOCK_MODE%" %SILENT_FLAG%
    ) else (
        "%_EXE%" Lock -Mode "%LOCK_MODE%" -Pin "%PIN_VAL%" %SILENT_FLAG%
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
