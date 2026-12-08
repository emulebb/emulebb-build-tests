@echo off
route.exe add 192.0.2.1 mask 255.255.255.255 10.0.2.2
if errorlevel 1 exit /b %errorlevel%
route.exe print 192.0.2.1
