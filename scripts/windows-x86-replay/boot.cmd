@echo off
setlocal
rem Install this file as a startup task only inside the dedicated replay base.
rem The launcher always boots the base through a writable disposable overlay.
for /l %%I in (1,1,90) do (
    for %%D in (D E F G H) do (
        if exist "%%D:\INPUT.JSN" if exist "%%D:\FOLLOW.CMD" if exist "%%D:\ROUTE.CMD" (
            call "%%D:\ROUTE.CMD"
            if errorlevel 1 goto shutdown
            call "%%D:\FOLLOW.CMD"
            goto shutdown
        )
    )
    %SystemRoot%\System32\timeout.exe /t 2 /nobreak >nul
)
:shutdown
%SystemRoot%\System32\shutdown.exe /s /t 0
