@echo off
cd /d "%~dp0"
echo ========================================================
echo  BITLOOM - Digital Forensics Investigation Platform
echo ========================================================
if not exist .venv ( python -m venv .venv )
call .venv\Scripts\activate.bat
pip install -q -r requirements.txt
if not exist .env copy .env.example .env >nul
if not exist ml\models\*\model.joblib ( echo No ML model found - training one from local files... & python -m ml.train )
python scripts\run_server.py
