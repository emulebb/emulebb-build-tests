@echo off
setlocal
set "QAROOT=%LOCALAPPDATA%\eMuleBBQA\replay-tools"
set "QA_TAR=%SystemRoot%\System32\tar.exe"
if exist "%QAROOT%" (
    echo Replay tools directory already exists. Use a fresh guest overlay.
    exit /b 1
)
mkdir "%QAROOT%\python" "%QAROOT%\git" || exit /b 1
echo Extracting the pinned Windows x86 tools and offline dependencies
"%QA_TAR%" -xf "%~dp0python.zip" -C "%QAROOT%\python" || exit /b 1
"%QA_TAR%" -xf "%~dp0deps.zip" -C "%QAROOT%\python" || exit /b 1
"%QA_TAR%" -xf "%~dp0psutil.zip" -C "%QAROOT%\python" || exit /b 1
"%QA_TAR%" -xf "%~dp0git.zip" -C "%QAROOT%\git" || exit /b 1
"%QAROOT%\python\python.exe" -B -u "%~dp0follow.py" "%~dp0." "%QAROOT%"
exit /b %errorlevel%
