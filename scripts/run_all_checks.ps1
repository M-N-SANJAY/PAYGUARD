# Run all PAYGUARD Phase 1 & Phase 2 build, lint, format, unit, integration, and CLI checks.
$ErrorActionPreference = "Stop"

$env:PATH = "$env:USERPROFILE\.cargo\bin;C:\Program Files\Go\bin;C:\Python313;C:\Python313\Scripts;$env:APPDATA\Python\Python313\Scripts;$env:PATH"

function Invoke-Checked {
    param([string]$Label, [scriptblock]$Cmd)
    Write-Host "`n=== $Label ===" -ForegroundColor Cyan
    & $Cmd
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE"
    }
}

Invoke-Checked "Rust Format Check" { cargo fmt --all -- --check }
Invoke-Checked "Rust Clippy" { cargo clippy --workspace --all-targets -- -D warnings }
Invoke-Checked "Rust Build" { cargo build --workspace }
Invoke-Checked "Rust Tests" { cargo test --workspace }
Invoke-Checked "Go Format Check" {
    $unformatted = gofmt -l gateway
    if ($unformatted) {
        Write-Host $unformatted
        exit 1
    }
}
Invoke-Checked "Go Vet" {
    Push-Location gateway
    try { go vet ./... } finally { Pop-Location }
}
Invoke-Checked "Go Gateway Tests" {
    Push-Location gateway
    try { go test -v ./... } finally { Pop-Location }
}
Invoke-Checked "Python Ruff Format Check" { uv run ruff format --check python integration_tests }
Invoke-Checked "Python Ruff Lint" { uv run ruff check python integration_tests }
Invoke-Checked "Python Unit & E2E Tests" { uv run pytest python/tests integration_tests -v }
Invoke-Checked "Frontend Tests" {
    Push-Location web
    try { npm test -- --run } finally { Pop-Location }
}
Invoke-Checked "Frontend Build" {
    Push-Location web
    try { npm run build } finally { Pop-Location }
}
Invoke-Checked "CLI Security Suite" { cargo run -p payguard-cli -- test }

Write-Host "`nALL PAYGUARD CHECKS PASSED." -ForegroundColor Green
