@echo off
rem  seh_lab.c -> seh_lab.exe  (x86, protections off for the lab)
rem  Double-click, or run from any command prompt.
setlocal
cd /d "%~dp0"

where cl >nul 2>nul
if not errorlevel 1 goto build

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto novs
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSDIR=%%i"
if not defined VSDIR goto novs
call "%VSDIR%\VC\Auxiliary\Build\vcvars32.bat" >nul
where cl >nul 2>nul
if errorlevel 1 goto novs

:build
echo [build] cl /Zi /Od /GS- seh_lab.c /link /SAFESEH:NO /DYNAMICBASE:NO /NXCOMPAT:NO
cl /nologo /Zi /Od /GS- seh_lab.c /link /SAFESEH:NO /DYNAMICBASE:NO /NXCOMPAT:NO
if errorlevel 1 goto fail
echo.
python lab.py check
goto end

:novs
echo [!] cl.exe not found.
echo     Open "x86 Native Tools Command Prompt for VS", cd to this folder, run build.bat again.
goto end

:fail
echo [!] build failed.

:end
echo.
pause
