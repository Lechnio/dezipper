@echo off
rem Author: Lechnio (https://github.com/Lechnio)
rem cargo with the CUDA build tools of this project (see cargo.ps1). A .cmd
rem receives its arguments as typed, "--" included, which PowerShell would drop.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0cargo.ps1" %*
exit /b %ERRORLEVEL%
