@echo off
setlocal
:: ──────────────────────────────────────────────────────────────────────────────
:: vair-collector — build script for Windows
::
:: Usage:
::   build.bat                  — compile only
::   build.bat run              — compile + run (xray.exe must be in folder)
::   build.bat run xray.exe     — compile + run with explicit xray path
:: ──────────────────────────────────────────────────────────────────────────────

if not exist go.mod (
    echo ERROR: Run build.bat from the vair-collector folder.
    pause & exit /b 1
)

echo [1/2] Building vair-collector.exe ...
go build -ldflags="-s -w" -o vair-collector.exe .
if errorlevel 1 (
    echo ERROR: Build failed.
    pause & exit /b 1
)
echo       OK  ^(vair-collector.exe^)

set "XRAY=%~2"
if "%XRAY%"=="" set "XRAY=xray.exe"
if /i "%~1"=="run" (
    echo [2/2] Starting: vair-collector.exe "%XRAY%"
    echo       UI: http://localhost:^<port^> ^(the port is asked at start-up^)
    echo.
    vair-collector.exe "%XRAY%"
) else (
    echo.
    echo Usage:
    echo   vair-collector.exe xray.exe
    echo   vair-collector.exe xray.exe --port 8081
    echo.
    echo Without --port it asks for the port at start-up ^(Enter = the last one used, 8080 the first time^).
    echo Open: http://localhost:^<port^>
)
endlocal
