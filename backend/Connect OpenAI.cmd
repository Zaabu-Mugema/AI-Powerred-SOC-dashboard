@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" setup_openai.py
) else (
  "..\..\..\work\soc-venv\Scripts\python.exe" setup_openai.py
)
if errorlevel 1 pause
