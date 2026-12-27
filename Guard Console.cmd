@echo off
rem SPDX-License-Identifier: Apache-2.0
setlocal
set "guard=%~dp0bin\sylenix-guard.exe"
if not exist "%guard%" (
  echo Build the console preview with make build first.
  pause
  exit /b 1
)
if "%~1"=="" (
  "%guard%" console
) else (
  "%guard%" console --audit "%~f1"
)
if errorlevel 1 pause
