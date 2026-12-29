# Manage PAYGUARD PostgreSQL schema migrations and least-privilege role passwords.
param(
    [ValidateSet("up", "down", "status")]
    [string]$Action = "up",
    [int]$Steps = 1,
    [string]$Dsn = $env:PAYGUARD_MIGRATOR_DATABASE_URL,
    [string]$MigrationsDir = "",
    [switch]$ConfigureRoles
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$GatewayDir = Join-Path $RepoRoot "gateway"
if ([string]::IsNullOrWhiteSpace($MigrationsDir)) {
    $MigrationsDir = Join-Path $RepoRoot "db\migrations"
}

if ([string]::IsNullOrWhiteSpace($Dsn)) {
    throw "Migrator DSN is required. Set PAYGUARD_MIGRATOR_DATABASE_URL or pass -Dsn."
}

$argsList = @(
    "run", "./cmd/payguard-migrate",
    "-action", $Action,
    "-steps", "$Steps",
    "-migrations-dir", $MigrationsDir,
    "-dsn", $Dsn
)
if ($ConfigureRoles) {
    $argsList += "-configure-roles"
}

Push-Location $GatewayDir
try {
    go @argsList
    $exitCode = $LASTEXITCODE
} finally {
    Pop-Location
}

exit $exitCode
