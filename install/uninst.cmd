@echo off
rem =========================================================================
rem  SbgBaselineGuard uninstall entry
rem  Inno's uninstaller writes unins000.dat inside {app}. Under sealed mode
rem  that write is denied (error 19) and the uninstaller exits immediately
rem  without deleting anything. So we flip the driver to audit mode first,
rem  then hand over to the real uninstaller.
rem  The registry UninstallString / QuietUninstallString point here.
rem =========================================================================
setlocal
if /i "%~1"=="--inner" goto inner

rem copy self to TEMP: the uninstaller deletes {app} while we are still running
copy /y "%~f0" "%TEMP%\sbg_uninst.cmd" >nul 2>&1
if not exist "%TEMP%\sbg_uninst.cmd" goto inline

start "" /wait "%SystemRoot%\System32\cmd.exe" /c ""%TEMP%\sbg_uninst.cmd" --inner "%~dp0..\..""
del "%TEMP%\sbg_uninst.cmd" >nul 2>&1
exit /b 0

:inline
set "APP=%~dp0..\.."
goto run

:inner
set "APP=%~2"

:run
if "%APP%"=="" set "APP=%~dp0..\.."

rem step 1: leave sealed mode (audit = log only, no blocking)
if exist "%APP%\SbgCli.exe" "%APP%\SbgCli.exe" mode audit >nul 2>&1

rem step 2: give the driver/service a moment to apply the new mode
"%SystemRoot%\System32\ping.exe" -n 3 127.0.0.1 >nul 2>&1

rem step 3: run the real Inno uninstaller
if exist "%APP%\unins000.exe" start "" /wait "%APP%\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
exit /b 0
