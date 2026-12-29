# Create a clean source-only PAYGUARD ZIP archive without target/, dist/, .git/, .venv/, or caches.
param(
    [string]$OutputZip = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistRoot = Join-Path $RepoRoot "dist"
$StagingRoot = Join-Path $DistRoot "staging-source"
$StageSrc = Join-Path $StagingRoot "PAYGUARD-source"
if ($OutputZip -eq "") {
    $OutputZip = Join-Path $DistRoot "PAYGUARD-source.zip"
}

function Get-DirBytes([string]$Path) {
    $sum = (Get-ChildItem -Force -Recurse -File $Path -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
    if ($null -eq $sum) { return [int64]0 }
    return [int64]$sum
}

function Copy-FilteredTree([string]$SourceDir, [string]$DestDir) {
    New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
    Get-ChildItem -Force $SourceDir | ForEach-Object {
        $name = $_.Name
        if ($_.PSIsContainer) {
            if ($name -match '^(\.git|\.venv|__pycache__|\.pytest_cache|\.ruff_cache|target|dist|run)$') {
                return
            }
            Copy-FilteredTree $_.FullName (Join-Path $DestDir $name)
        } else {
            if ($_.Extension -in @('.pyc', '.pyo', '.pdb', '.log')) {
                return
            }
            if ($name -eq ".env") {
                return
            }
            Copy-Item $_.FullName (Join-Path $DestDir $name)
        }
    }
}

Write-Host "=== Cleaning source staging directory ===" -ForegroundColor Cyan
if (Test-Path $StagingRoot) { Remove-Item -Recurse -Force $StagingRoot }
if (Test-Path $OutputZip) { Remove-Item -Force $OutputZip }
New-Item -ItemType Directory -Force -Path $StageSrc | Out-Null

$rootFiles = @("Cargo.toml", "Cargo.lock", "pyproject.toml", "uv.lock", "README.md", ".gitignore")
foreach ($f in $rootFiles) {
    $srcPath = Join-Path $RepoRoot $f
    if (Test-Path $srcPath) {
        Copy-Item $srcPath (Join-Path $StageSrc $f)
    }
}

$sourceDirs = @("crates", "gateway", "python", "fixtures", "integration_tests", "docs", "packaging", "scripts")
foreach ($d in $sourceDirs) {
    $srcDir = Join-Path $RepoRoot $d
    if (Test-Path $srcDir) {
        Copy-FilteredTree $srcDir (Join-Path $StageSrc $d)
    }
}

Write-Host "=== Verifying zero forbidden artifacts in source staging ===" -ForegroundColor Cyan
$forbidden = Get-ChildItem -Force -Recurse $StageSrc | Where-Object {
    $_.Name -match '^(\.git|\.venv|__pycache__|\.pytest_cache|\.ruff_cache|target|dist|run)$' -or
    $_.Extension -in @('.pyc', '.pyo', '.pdb', '.log')
}
if ($forbidden) {
    $names = ($forbidden | ForEach-Object { $_.FullName }) -join ", "
    throw "Forbidden artifacts found in source staging: $names"
}

New-Item -ItemType Directory -Force -Path (Split-Path -Parent $OutputZip) | Out-Null
$extractedBytes = Get-DirBytes $StageSrc
Compress-Archive -Path $StageSrc -DestinationPath $OutputZip -CompressionLevel Optimal -Force
$zipBytes = (Get-Item $OutputZip).Length
Remove-Item -Recurse -Force $StagingRoot

Write-Host "`n=== Clean Source Archive Measurements ===" -ForegroundColor Green
Write-Host ("Extracted source size  : {0,12:N0} bytes ({1:N2} MB)" -f $extractedBytes, ($extractedBytes / 1MB))
Write-Host ("Compressed source ZIP  : {0,12:N0} bytes ({1:N2} MB)  [{2}]" -f $zipBytes, ($zipBytes / 1MB), $OutputZip)
