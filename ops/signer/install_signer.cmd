@echo off
rem One-time setup of the cretula signer in the signing account.
rem Double-click this file; it runs install_signer.ps1 next to it.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_signer.ps1"
pause
