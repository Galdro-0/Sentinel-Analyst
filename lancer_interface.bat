@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Environnement Python introuvable.
  echo Creez-le avec : python -m venv .venv
  echo Puis : .venv\Scripts\python.exe -m pip install -r requirements-interface.lock.txt
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m streamlit run app.py
