# Build a clean, self-contained PAYGUARD Phase 2.1 release directory and ZIP archive.
# Never includes target/, .venv/, .git/, caches, tests, or PDB/debug symbols.
param(
    [string]$Version = "0.2.1-prototype"
)

$ErrorActionPreference = "Stop"

$env:PATH = "$env:USERPROFILE\.cargo\bin;C:\Program Files\Go\bin;C:\Python313;C:\Python313\Scripts;$env:APPDATA\Python\Python313\Scripts;$env:PATH"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistRoot = Join-Path $RepoRoot "dist"
$StagingRoot = Join-Path $DistRoot "staging"
$StagePkg = Join-Path $StagingRoot "PAYGUARD"
$FinalPkg = Join-Path $DistRoot "PAYGUARD"
$ZipPath = Join-Path $DistRoot "PAYGUARD-release-windows-amd64.zip"

function Get-DirBytes([string]$Path) {
    $sum = (Get-ChildItem -Force -Recurse -File $Path -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    if ($null -eq $sum) { return [int64]0 }
    return [int64]$sum
}

Write-Host "=== Cleaning staging and previous release output ===" -ForegroundColor Cyan
if (Test-Path $StagingRoot) { Remove-Item -Recurse -Force $StagingRoot }
if (Test-Path $FinalPkg) { Remove-Item -Recurse -Force $FinalPkg }
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
New-Item -ItemType Directory -Force -Path $StagePkg | Out-Null

Write-Host "=== Building Rust release binary (opt-level=s, thin LTO, stripped) ===" -ForegroundColor Cyan
Push-Location $RepoRoot
try {
    cargo build --release -p payguard-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo release build failed" }
} finally {
    Pop-Location
}

$RustReleaseBin = Join-Path $RepoRoot "target\release\payguard.exe"
$GoOutBin = Join-Path $StagePkg "payguard-gateway.exe"

Write-Host "=== Building Go release binary (-trimpath -ldflags='-s -w') ===" -ForegroundColor Cyan
Push-Location (Join-Path $RepoRoot "gateway")
try {
    go build -trimpath -ldflags="-s -w" -o $GoOutBin ./cmd/payguard-gateway
    if ($LASTEXITCODE -ne 0) { throw "go release build failed" }
} finally {
    Pop-Location
}

Write-Host "=== Staging runtime files only ===" -ForegroundColor Cyan
Copy-Item $RustReleaseBin (Join-Path $StagePkg "payguard.exe")

# Config, scripts, docs
foreach ($sub in @("config", "scripts", "docs", "python")) {
    New-Item -ItemType Directory -Force -Path (Join-Path $StagePkg $sub) | Out-Null
}
Copy-Item (Join-Path $RepoRoot "packaging\config\.env.example") (Join-Path $StagePkg "config\.env.example")
Copy-Item (Join-Path $RepoRoot "packaging\config\trusted_merchants.json") (Join-Path $StagePkg "config\trusted_merchants.json")
Copy-Item (Join-Path $RepoRoot "packaging\scripts\*.ps1") (Join-Path $StagePkg "scripts\")
Copy-Item (Join-Path $RepoRoot "packaging\docs\*.md") (Join-Path $StagePkg "docs\")

# Verify trusted_merchants.json contains NO private key material ("d")
$tmPath = Join-Path $StagePkg "config\trusted_merchants.json"
$tmObj = Get-Content $tmPath -Raw | ConvertFrom-Json
foreach ($m in $tmObj.merchants) {
    if ($null -ne $m.public_jwk.PSObject.Properties["d"]) {
        throw "FATAL: private key field 'd' found in trusted_merchants.json for $($m.merchant_id)"
    }
}

# Python AP2 adapter runtime files only (no __pycache__, no tests, no .venv)
$StagePyPkg = Join-Path $StagePkg "python\payguard_ap2"
New-Item -ItemType Directory -Force -Path $StagePyPkg | Out-Null
Get-ChildItem -File (Join-Path $RepoRoot "python\payguard_ap2") -Filter "*.py" | ForEach-Object {
    Copy-Item $_.FullName (Join-Path $StagePyPkg $_.Name)
}
Copy-Item (Join-Path $RepoRoot "packaging\python\requirements-runtime.txt") (Join-Path $StagePkg "python\requirements-runtime.txt")
Copy-Item (Join-Path $RepoRoot "packaging\python\setup-python.ps1") (Join-Path $StagePkg "python\setup-python.ps1")
# Rewrite package discovery path so python/pyproject.toml is self-contained inside dist/PAYGUARD/python/
$pyprojectText = Get-Content (Join-Path $RepoRoot "pyproject.toml") -Raw
$pyprojectText = $pyprojectText.Replace('where = ["python"]', 'where = ["."]')
Set-Content -Path (Join-Path $StagePkg "python\pyproject.toml") -Value $pyprojectText -NoNewline
Copy-Item (Join-Path $RepoRoot "uv.lock") (Join-Path $StagePkg "python\uv.lock")

# Generate manifest.json with SHA-256 hashes and pinned dependency metadata
$rustItem = Get-Item (Join-Path $StagePkg "payguard.exe")
$goItem = Get-Item $GoOutBin
$rustHash = (Get-FileHash $rustItem.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
$goHash = (Get-FileHash $goItem.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
$tmItem = Get-Item $tmPath
$tmHash = (Get-FileHash $tmItem.FullName -Algorithm SHA256).Hash.ToLowerInvariant()

$fileList = Get-ChildItem -Recurse -File $StagePkg | Sort-Object FullName | ForEach-Object {
    $_.FullName.Substring($StagePkg.Length + 1).Replace("\", "/")
}

$manifest = [ordered]@{
    product              = "PAYGUARD"
    version              = $Version
    status               = "prototype-only"
    platform             = "windows/amd64"
    built_at_utc         = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    ap2_dependency       = "ap2 @ git+https://github.com/google-agentic-commerce/AP2.git@e1ea56db72a6385bce3e5c1112b3a56ce60acb43"
    ap2_spec_version     = "v0.2"
    python_requirement   = "Python >=3.11 (optional; required only for AP2 verification)"
    go_dependencies      = "stdlib only (zero external modules)"
    binaries             = [ordered]@{
        "payguard.exe" = [ordered]@{
            size_bytes = $rustItem.Length
            sha256     = $rustHash
        }
        "payguard-gateway.exe" = [ordered]@{
            size_bytes = $goItem.Length
            sha256     = $goHash
        }
    }
    trusted_configs      = [ordered]@{
        "config/trusted_merchants.json" = [ordered]@{
            schema_version = $tmObj.schema_version
            size_bytes     = $tmItem.Length
            sha256         = $tmHash
            note           = "Synthetic prototype public EC P-256 trust anchors only (no private keys)"
        }
    }
    files                = $fileList
}
$manifest | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $StagePkg "manifest.json") -Encoding UTF8

# Strict forbidden-artifact verification
Write-Host "=== Verifying zero forbidden artifacts in staging ===" -ForegroundColor Cyan
$forbidden = Get-ChildItem -Force -Recurse $StagePkg | Where-Object {
    $_.Name -match '^(\.git|\.venv|__pycache__|\.pytest_cache|\.ruff_cache|target)$' -or
    $_.Extension -in @('.pdb', '.pyc', '.pyo', '.log')
}
if ($forbidden) {
    $names = ($forbidden | ForEach-Object { $_.FullName }) -join ", "
    throw "Forbidden artifacts found in staging: $names"
}

Write-Host "=== Finalizing dist/PAYGUARD and creating ZIP archive ===" -ForegroundColor Cyan
Move-Item $StagePkg $FinalPkg
Remove-Item -Recurse -Force $StagingRoot
Compress-Archive -Path $FinalPkg -DestinationPath $ZipPath -CompressionLevel Optimal -Force

$extractedBytes = Get-DirBytes $FinalPkg
$zipBytes = (Get-Item $ZipPath).Length

Write-Host "`n=== Release Package Measurements ===" -ForegroundColor Green
Write-Host ("Rust release binary : {0,12:N0} bytes ({1:N2} MB)" -f $rustItem.Length, ($rustItem.Length / 1MB))
Write-Host ("Go release binary   : {0,12:N0} bytes ({1:N2} MB)" -f $goItem.Length, ($goItem.Length / 1MB))
Write-Host ("Extracted package   : {0,12:N0} bytes ({1:N2} MB)  [{2}]" -f $extractedBytes, ($extractedBytes / 1MB), $FinalPkg)
Write-Host ("Compressed archive  : {0,12:N0} bytes ({1:N2} MB)  [{2}]" -f $zipBytes, ($zipBytes / 1MB), $ZipPath)
