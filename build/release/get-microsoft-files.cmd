@echo off
rem Fetches the CIM files of Microsoft that may not be part of the download. See README.txt.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0get-microsoft-files.ps1" %*
set rc=%errorlevel%
if not %rc%==0 (echo. & echo The files were not installed.)
if "%~1"=="" pause
exit /b %rc%
