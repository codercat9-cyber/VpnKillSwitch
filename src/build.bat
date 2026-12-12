@echo off
setlocal
cd /d "%~dp0"

echo Compiling resources...
windres resource.rc -O coff -o resource.o
if errorlevel 1 goto fail

echo Assembling...
gcc -c proxy_core_asm.s -o proxy_core_asm.o
if errorlevel 1 goto fail

echo Testing assembly against the C reference...
gcc -O2 -Wall -Wextra asmtest.c proxy_core_asm.o -o asmtest.exe
if errorlevel 1 goto fail
rem Explicit path: this machine does not search the current directory.
"%~dp0asmtest.exe"
if errorlevel 1 goto asmfail

echo Compiling core...
gcc -O2 -Wall -Wextra -mwindows ^
    main.c proxy_core.c netutil.c settings.c logbuf.c ipc.c cleanup.c ^
    proxy_core_asm.o resource.o ^
    -o vpn_proxy_daemon.exe ^
    -lws2_32 -lwininet -liphlpapi -lshell32 -lole32 -ladvapi32
if errorlevel 1 goto fail

echo.
echo Build successful: vpn_proxy_daemon.exe
echo Run build_ui.bat for the window (needs the .NET SDK).
goto end

:asmfail
echo.
echo The assembly no longer matches the C reference. Build stopped.
exit /b 1

:fail
echo.
echo Build FAILED.
exit /b 1

:end
endlocal
