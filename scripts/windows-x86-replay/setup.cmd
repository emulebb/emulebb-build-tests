@echo off
setlocal
if /i not "%PROCESSOR_ARCHITECTURE%"=="x86" exit /b 1
if defined PROCESSOR_ARCHITEW6432 exit /b 1
set "ROOT=%ProgramData%\eMuleBBQA"
set "TASK=eMuleBBQA-Windows-x86-Replay"
set "SCHEDULER=%SystemRoot%\System32\schtasks.exe"
if exist "%ROOT%" exit /b 1
"%SCHEDULER%" /query /tn "%TASK%" >nul 2>&1
if not errorlevel 1 exit /b 1
mkdir "%ROOT%" || exit /b 1
copy /b "%~dp0boot.cmd" "%ROOT%\boot.cmd" >nul || exit /b 1
"%SCHEDULER%" /create /tn "%TASK%" /sc ONSTART /ru SYSTEM /rl HIGHEST /tr "%ROOT%\boot.cmd" || exit /b 1
"%SCHEDULER%" /query /tn "%TASK%" /fo LIST /v || exit /b 1
echo Windows x86 startup task provisioned. Shut down this guest before preparing a new base.
