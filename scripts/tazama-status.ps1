# Check status and health of the isolated Tazama v4.0.0 stack.
$ErrorActionPreference = "Continue"

$repoRoot = Split-Path -Parent $PSScriptRoot
$composeFile = Join-Path $repoRoot "tazama\docker-compose.tazama.yml"
$envFile = Join-Path $repoRoot "tazama\.env"

$argsList = @("compose", "-f", $composeFile)
if (Test-Path $envFile) {
    $argsList += @("--env-file", $envFile)
}
$argsList += "ps"

& docker @argsList

try {
    $tms = Invoke-RestMethod -Uri "http://127.0.0.1:5000/health" -TimeoutSec 3
    Write-Host "TMS /health: $($tms | ConvertTo-Json -Compress)" -ForegroundColor Green
} catch {
    Write-Host "TMS /health: UNREACHABLE ($($_.Exception.Message))" -ForegroundColor Red
}

try {
    $nats = Invoke-RestMethod -Uri "http://127.0.0.1:8222/healthz" -TimeoutSec 3
    Write-Host "NATS /healthz: $($nats | ConvertTo-Json -Compress)" -ForegroundColor Green
} catch {
    Write-Host "NATS /healthz: UNREACHABLE ($($_.Exception.Message))" -ForegroundColor Red
}
