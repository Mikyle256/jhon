@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title 远航刷题帮

where node >nul 2>nul
if errorlevel 1 (
  echo.
  echo  [错误] 没有找到 Node.js。
  echo  请先安装 Node.js 24 或更高版本：https://nodejs.org/
  echo  安装完成后重新双击本文件。
  echo.
  pause
  exit /b 1
)

echo.
echo  正在启动「远航刷题帮」...
echo  启动后请不要关闭这个窗口；关闭窗口 = 停止服务。
echo.
node server.mjs

echo.
echo  服务已停止。按任意键关闭窗口。
pause >nul