@echo off
chcp 65001 >nul
title AutoQAScan Local Launcher
echo ============================================================
echo   AutoQAScan - Web and APK Automated QA Inspection Platform
echo   URL: http://127.0.0.1:8790/
echo ============================================================
cd /d "%~dp0"
start "" "http://127.0.0.1:8790/"
python server.py --port 8790
pause
