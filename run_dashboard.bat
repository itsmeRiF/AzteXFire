@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
  echo Virtual environment not found. Run: py -m venv .venv
  echo Then: .venv\Scripts\activate.bat ^& pip install -r requirements.txt
  pause
  exit /b 1
)
.venv\Scripts\python.exe dashboard\app.py
pause
