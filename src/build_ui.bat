@echo off
setlocal
cd /d "%~dp0"

rem Framework-dependent on purpose: the .NET 8 desktop runtime is already
rem installed, so the window stays a few hundred KB instead of 130 MB.

echo Publishing the window...
dotnet publish ui\VpnKillUI.csproj -c Release -r win-x64 ^
    -p:SelfContained=false -p:PublishSingleFile=true ^
    -o "%~dp0." --nologo -v quiet
if errorlevel 1 goto fail

echo.
echo Build successful: VpnKillUI.exe
goto end

:fail
echo.
echo Build FAILED. Is the .NET SDK installed?
exit /b 1

:end
endlocal
