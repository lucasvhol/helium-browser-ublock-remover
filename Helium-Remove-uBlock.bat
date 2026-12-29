@echo off
setlocal
title Helium - Remove Pre-installed uBlock Origin

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Helium-Remove-uBlock.ps1" %*
echo.
pause
