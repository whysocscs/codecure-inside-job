@echo off
setlocal
cd /d "%~dp0"
if exist codecure.exe (
  codecure.exe
  goto :eof
)
where go >nul 2>nul
if errorlevel 1 (
  echo [ERROR] codecure.exe was not found. Download the Windows release package.
  pause
  exit /b 1
)
echo Development mode: building with the installed Go toolchain...
go run ./cmd/codecure -data-dir data

