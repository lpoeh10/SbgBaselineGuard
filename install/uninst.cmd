@echo off
rem =========================================================================
rem  SbgBaselineGuard uninstall entry (Inno UninstallString / QuietUninstallString)
rem
rem  ENCODING: pure ASCII + CRLF on purpose. cmd.exe parses batch files in the
rem  OEM code page (936/437/65001 differ) and needs CRLF; a UTF-8 or LF-only
rem  file makes cmd execute mangled fragments (VM 2026-12-29: exit 255, a
rem  flood of "is not recognized" lines, uninstall never ran). The Chinese
rem  write-up lives in the v2.82 defect list markdown.
rem
rem  WHERE THIS FILE LIVES: %ProgramData%\SbgBaselineGuard\uninst_entry.cmd,
rem  NOT inside {app}. Three defects found on the VM in one evening forced it:
rem   1) Inno's uninstaller must write unins000.dat inside {app}; under sealed
rem      mode our own driver denies that write (error 19), so the uninstaller
rem      exits at once and removes nothing -> flip to audit mode first.
rem   2) The entry used to sit in {app}\_payload\install and copy itself to
rem      %TEMP% to escape the fact that cmd holds its script open. The copy
rem      then died anyway: this product redirects the user Temp into
rem      C:\SbgData\Users\<SID>\Temp and uninstall.ps1 wipes that redirected
rem      Temp while restoring the original TEMP -- the running batch file
rem      disappeared mid-run (verified with a sentinel file), cmd printed
rem      "The system cannot find the path specified." and returned 1.
rem   3) Even with the copy in a stable place, the OUTER pass still ran from
rem      {app}: it waits for the inner pass, {app} is deleted meanwhile, and
rem      cmd cannot re-read its own script -> the outer dies with 1 after a
rem      fully successful uninstall, leaving its staged copy behind.
rem  So: single pass, no self-copy, and the script itself is installed outside
rem  {app}. {app} is read from app.ini written by the installer ([INI]).
rem
rem  WHY THE EXIT CODE IS NOT PROPAGATED: VM 2026-12-29, unins000.exe returned
rem  1 although its own log said "Uninstallation process succeeded. Removed
rem  all? Yes" -- the tail was "Failed to remove temporary directory:
rem  ...\is-xxxx.tmp", i.e. its exit code describes how clean its own cleanup
rem  was, not what is left on disk. (The uninstaller now also gets its own temp
rem  dir below, so that case should not occur.) We verify by fact: service,
rem  driver, files, install dir. 0 = clean, 4 = leftovers, 3 = no uninstaller.
rem =========================================================================
setlocal

set "LOGDIR=%ProgramData%\SbgBaselineGuard"
if not exist "%LOGDIR%" md "%LOGDIR%" >nul 2>&1
set "LOG=%LOGDIR%\uninst.log"
echo ==== uninst %DATE% %TIME% entry=%~f0 ====>> "%LOG%" 2>nul

rem APP comes from app.ini ([sbg] AppDir=...), written at install time
set "APP="
if exist "%LOGDIR%\app.ini" for /f "usebackq tokens=1,2 delims==" %%A in ("%LOGDIR%\app.ini") do if /i "%%A"=="AppDir" set "APP=%%B"
if not defined APP (
  echo [FAIL] app.ini missing or has no AppDir, uninstall not run>> "%LOG%"
  exit /b 3
)
echo app=%APP%>> "%LOG%" 2>nul

rem step 1: leave sealed mode (audit = log only, nothing blocked)
if exist "%APP%\SbgCli.exe" "%APP%\SbgCli.exe" mode audit >nul 2>&1

rem step 2: give the driver a moment to apply the mode
"%SystemRoot%\System32\ping.exe" -n 3 127.0.0.1 >nul 2>&1

rem step 3: hand over to the real uninstaller
if not exist "%APP%\unins000.exe" (
  echo [FAIL] %APP%\unins000.exe not found, uninstall not run>> "%LOG%"
  exit /b 3
)

rem own temp dir for the uninstaller, away from the redirected %TEMP%
set "SBGTMP=%LOGDIR%\tmp"
if not exist "%SBGTMP%" md "%SBGTMP%" >nul 2>&1
set "TEMP=%SBGTMP%"
set "TMP=%SBGTMP%"

start "" /wait "%APP%\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG="%LOGDIR%\unins000.log"
set "RC=%ERRORLEVEL%"
echo unins000 rc=%RC%>> "%LOG%" 2>nul

rem step 4: post-check by fact, and drop the empty shell dir if any
"%SystemRoot%\System32\ping.exe" -n 3 127.0.0.1 >nul 2>&1
set "LEFT="
if exist "%APP%\unins000.exe" set "LEFT=1"
if exist "%APP%\SbgService.exe" set "LEFT=1"
sc.exe query SbgBaselineGuard >nul 2>&1 && set "LEFT=1"
if exist "%SystemRoot%\System32\drivers\SbgFilter.sys" set "LEFT=1"
if exist "%APP%" (
  set "NE="
  for /f "delims=" %%F in ('dir /b /a-d "%APP%" 2^>nul') do set "NE=1"
  for /f "delims=" %%F in ('dir /b /ad "%APP%" 2^>nul') do set "NE=1"
  if not defined NE rd "%APP%" >nul 2>&1
  if exist "%APP%" set "LEFT=1"
)
if defined LEFT (
  echo [FAIL] leftovers detected after uninstall, unins000 rc=%RC%>> "%LOG%"
  exit /b 4
)
if not "%RC%"=="0" (
  echo [INFO] unins000 rc=%RC% but post-check passed (only its own temp dir cleanup failed)>> "%LOG%"
)
echo [OK] uninstall verified clean>> "%LOG%" 2>nul
rem v2.82b (N11): recycle the uninstaller's own temp dir. Measured on VM: it is
rem left behind under ProgramData (tmp\is-...\ _unins.tmp, ~4.4 MB). Entry
rem script and logs are kept on purpose as an audit trail.
rd /s /q "%SBGTMP%" >nul 2>&1

rem drop app.ini (the install no longer exists); keep the log dir itself.
del "%LOGDIR%\app.ini" >nul 2>&1
exit /b 0
