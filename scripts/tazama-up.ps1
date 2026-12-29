# Start the isolated pinned Tazama v4.0.0 risk monitoring stack.
param(
    [switch]$Wait
)
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$composeFile = Join-Path $repoRoot "tazama\docker-compose.tazama.yml"
$envFile = Join-Path $repoRoot "tazama\.env"

$argsList = @("compose", "-f", $composeFile)
if (Test-Path $envFile) {
    $argsList += @("--env-file", $envFile)
}
$argsList += @("up", "-d")
if ($Wait) {
    $argsList += "--wait"
}

& docker @argsList
if ($LASTEXITCODE -ne 0) {
    throw "docker compose up failed with exit code $LASTEXITCODE"
}

Write-Host "Tazama v4.0.0 stack started. TMS endpoint: http://127.0.0.1:5000  NATS: nats://127.0.0.1:4222" -ForegroundColor Green
