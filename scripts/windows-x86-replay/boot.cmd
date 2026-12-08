@echo off
setlocal
rem Install this file as a startup task only inside the dedicated replay base.
rem The launcher always boots the base through a writable disposable overlay.
set "LOCALAPPDATA=%~dp0profile"
for /l %%I in (1,1,90) do (
    for %%D in (D E F G H) do (
        if exist "%%D:\input.json" if exist "%%D:\follow.cmd" if exist "%%D:\route.cmd" (
            call "%%D:\ROUTE.CMD"
            if errorlevel 1 goto shutdown
            call "%%D:\FOLLOW.CMD"
            goto shutdown
        )
    )
    %SystemRoot%\System32\ping.exe -n 3 127.0.0.1 >nul
)
:shutdown
%SystemRoot%\System32\shutdown.exe /s /t 0
