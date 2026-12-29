# Stop the isolated Tazama v4.0.0 risk monitoring stack.
param(
    [switch]$Volumes
)
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$composeFile = Join-Path $repoRoot "tazama\docker-compose.tazama.yml"
$envFile = Join-Path $repoRoot "tazama\.env"

$argsList = @("compose", "-f", $composeFile)
if (Test-Path $envFile) {
    $argsList += @("--env-file", $envFile)
}
$argsList += "down"
if ($Volumes) {
    $argsList += "-v"
}

& docker @argsList
if ($LASTEXITCODE -ne 0) {
    throw "docker compose down failed with exit code $LASTEXITCODE"
}

Write-Host "Tazama v4.0.0 stack stopped." -ForegroundColor Yellow
