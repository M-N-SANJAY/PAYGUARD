# Installs the optional KYNEX Python AP2 verification adapter into python\.venv
# using the pinned uv.lock (no dev tools, no developer repository required).
$ErrorActionPreference = "Stop"

$PyDir = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    throw "uv is required to install the pinned AP2 runtime cleanly. Install uv from https://docs.astral.sh/uv/"
}

Write-Host "=== Installing KYNEX AP2 runtime dependencies (no-dev, frozen lockfile) ===" -ForegroundColor Cyan
Push-Location $PyDir
try {
    uv sync --frozen --no-dev
    if ($LASTEXITCODE -ne 0) {
        throw "uv sync failed with exit code $LASTEXITCODE"
    }
    $VenvPython = Join-Path $PyDir ".venv\Scripts\python.exe"
    if (-not (Test-Path $VenvPython)) {
        $VenvPython = Join-Path $PyDir ".venv\bin\python"
    }
    if (-not (Test-Path $VenvPython)) {
        throw "Expected venv python executable not found under $PyDir\.venv"
    }
    & $VenvPython -m kynex_ap2.cli --help | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "kynex-ap2 CLI verification failed"
    }
    Write-Host "`nAP2 Python runtime installed successfully." -ForegroundColor Green
    Write-Host "Set KYNEX_PYTHON_BIN=$VenvPython"
} finally {
    Pop-Location
}
