@echo off
setlocal
chcp 65001 >nul
echo ============================================================
echo   AEGIS Environment Setup (Windows)
echo ============================================================
echo.

if not exist ".env" if exist ".env.example" (
    copy ".env.example" ".env" >nul
    echo [OK] Created .env from .env.example
)

echo [1/5] Checking Rust toolchain...
where rustc >nul 2>&1
if errorlevel 1 (
    winget install --id Rustlang.Rustup -e --source winget
) else (
    rustc --version
)

echo [2/5] Checking Foundry (forge / cast / anvil)...
where forge >nul 2>&1
if errorlevel 1 (
    echo Install Foundry from https://getfoundry.sh (foundryup^)
) else (
    forge --version
)

echo [3/5] Checking CMake, Ninja, and C++ compiler...
where cmake >nul 2>&1
if errorlevel 1 (
    winget install --id Kitware.CMake -e --source winget
) else (
    cmake --version | findstr /r "cmake version"
)
where ninja >nul 2>&1
if errorlevel 1 (
    winget install --id Ninja-build.Ninja -e --source winget
) else (
    ninja --version
)

echo [4/5] Checking Python 3 and rich...
where python >nul 2>&1
if errorlevel 1 (
    winget install --id Python.Python.3.12 -e --source winget
) else (
    python --version
    python -m pip install -q rich
)

echo [5/5] Checking Docker (optional, for containerized tooling)...
where docker >nul 2>&1
if errorlevel 1 (
    echo [SKIP] Docker not found (optional).
) else (
    docker --version
)

echo.
echo Setup complete. Next steps:
echo   1. cargo build -p aegis-cli --release
echo   2. cmake -S oracles/cpp -B oracles/cpp/build -G Ninja ^&^& cmake --build oracles/cpp/build
echo   3. cd contracts ^&^& forge build --sizes
echo   4. Double-click demo.bat for the local runtime walkthrough.
echo.
pause
