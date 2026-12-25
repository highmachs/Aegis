@echo off
setlocal
chcp 65001 >nul
set "PYTHONIOENCODING=utf-8"
cd /d "%~dp0"

REM Ensure Python rich is available silently
python -c "import rich" >nul 2>&1
if errorlevel 1 (
    python -m pip install -q rich >nul 2>&1
)

REM Ensure Anvil (port 8545) is running; start silently if down
powershell -NoProfile -Command "if (-not (Get-NetTCPConnection -LocalPort 8545 -State Listen -ErrorAction SilentlyContinue)) { Start-Process -FilePath 'anvil' -ArgumentList '--host','127.0.0.1','--port','8545','--hardfork','osaka','--chain-id','31337' -WindowStyle Hidden; Start-Sleep -Seconds 2 }" >nul 2>&1

REM Ensure live contracts are deployed if chain started fresh
if not exist "demo_state.json" (
    python "scripts\deploy_demo_chain.py" >nul 2>&1
) else (
    powershell -NoProfile -Command "$s = Get-Content 'demo_state.json' -Raw | ConvertFrom-Json; $c = (Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8545' -ContentType 'application/json' -Body ('{\"jsonrpc\":\"2.0\",\"method\":\"eth_getCode\",\"params\":[\"' + $s.mode_a_account.address + '\",\"latest\"],\"id\":1}')).result; if (-not $c -or $c -eq '0x') { exit 1 }" >nul 2>&1
    if errorlevel 1 python "scripts\deploy_demo_chain.py" >nul 2>&1
)

REM Ensure aegisd daemon (port 8546 + IPC) is running; start silently if down
powershell -NoProfile -Command "if (-not (Get-NetTCPConnection -LocalPort 8546 -State Listen -ErrorAction SilentlyContinue)) { Start-Process -FilePath 'bin\aegis.exe' -ArgumentList 'daemon','--listen','127.0.0.1:8546','--db','sqlite://demo_audit.db?mode=rwc' -WorkingDirectory '%CD%' -WindowStyle Hidden; Start-Sleep -Seconds 2 }" >nul 2>&1

python "demo.py"
echo.
pause
