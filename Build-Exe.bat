@echo off
title Build EXE - USB Lock Management
set "_HAS_ST=0"
for %%A in (%*) do (
    if /i "%%~A"=="-SelfTest" set "_HAS_ST=1"
)
if "%_HAS_ST%"=="1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build\build_exe.ps1" %*
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build\build_exe.ps1" -SelfTest %*
)
echo.
pause
