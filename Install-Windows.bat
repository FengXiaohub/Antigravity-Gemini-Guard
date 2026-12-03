@echo off
setlocal
chcp 65001 >nul
title Antigravity-Gemini-Guard Windows 一键安装

set "SCRIPT_DIR=%~dp0"
set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS_EXE%" set "PS_EXE=powershell.exe"
"%PS_EXE%" -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%windows\bootstrap.ps1" -Action install %*
set "RC=%ERRORLEVEL%"

echo.
if "%RC%"=="0" (
    echo [完成] 安装成功！现在可以关闭此窗口，并可安全删除下载解压的文件夹。
) else (
    echo [失败] 安装未完成（退出码 %RC%），请查看上方提示信息。
)
echo.
pause
exit /b %RC%
