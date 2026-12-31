@echo off
rem FocusCode Keyless launcher
setlocal
where pythonw >nul 2>&1
if %errorlevel%==0 (
  start "" pythonw "%~dp0fc_launch.py"
) else (
  start "" python "%~dp0fc_launch.py"
)
exit /b 0
