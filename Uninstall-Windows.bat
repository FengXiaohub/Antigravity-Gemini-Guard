@echo off
setlocal
chcp 65001 >nul
title Antigravity-Gemini-Guard Windows 一键卸载

set "SCRIPT_DIR=%~dp0"
set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS_EXE%" set "PS_EXE=powershell.exe"
"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%windows\bootstrap.ps1" -Action uninstall %*
set "RC=%ERRORLEVEL%"

echo.
if "%RC%"=="0" (
    echo [完成] 卸载已完成。
) else (
    echo [失败] 卸载过程出现错误（退出码 %RC%）。
)
echo.
pause
exit /b %RC%
