@echo off
title OPENCLAW SOC Agent
color 0A

echo.
echo    ____  ____  ____  _  _  ___  __      __   _    _
echo   / __ \/ __ \/ __ \/ \/ // _ \/ /  ___/ /  /_\  \ /\ /\
echo  / /_/ / /_/ / /_/ /    // // / /__/ _  /  //_\\  \ V  V /
echo  \____/ .___/\___/_/\/_/ \___/____/\___/  /  _  \  \_/\_/
echo       /_/
echo.
echo        S O C   M U L T I - A G E N T   P L A T F O R M
echo        [ Triage ] [ OSINT ] [ ThreatIntel ] [ Hunter ] [ Forensics ]
echo.

:: Controlla Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERRORE] Python non trovato. Installa Python 3.10+
    pause
    exit /b 1
)

:: Controlla Ollama
echo [1/3] Verifica Ollama...
curl -s http://localhost:11434/api/tags >nul 2>&1
if %errorlevel% neq 0 (
    echo [WARN] Ollama non attivo. Avvio in corso...
    start /min "" ollama serve
    timeout /t 3 /nobreak >nul
)

:: Installa dipendenze se necessario
echo [2/3] Verifica dipendenze Python...
pip show flask >nul 2>&1
if %errorlevel% neq 0 (
    echo Installazione dipendenze...
    pip install -r requirements.txt -q
)

:: Avvio Flask
echo [3/3] Avvio OPENCLAW...
echo.
echo  Interfaccia: http://localhost:5000
echo  Premi CTRL+C per fermare
echo.

start "" http://localhost:5000
python main.py

pause
