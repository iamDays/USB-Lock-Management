@echo off
set "_EXE=%~dp0dist\USB Lock Management.exe"
if not exist "%_EXE%" if exist "%ProgramFiles%\USB Lock Management\USB Lock Management.exe" set "_EXE=%ProgramFiles%\USB Lock Management\USB Lock Management.exe"

if exist "%_EXE%" (
    start "" "%_EXE%"
    exit /b 0
)

echo.
echo  [GAGAL] USB Lock Management.exe tidak ditemukan.
echo  Jalankan Build-Exe.bat terlebih dahulu untuk mengompilasi dist\USB Lock Management.exe.
echo.
pause
exit /b 1
