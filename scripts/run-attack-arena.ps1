# Run the PAYGUARD Batch 3 Attack Arena CLI.
param(
    [string]$Category = "",
    [string]$Scenario = "",
    [ValidateSet("protection-on", "protection-off-simulated")]
    [string]$Mode = "protection-on",
    [switch]$Json
)
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$argsList = @("run", "./cmd/payguard-arena", "--mode", $Mode)
if ($Category) { $argsList += @("--category", $Category) }
if ($Scenario) { $argsList += @("--scenario", $Scenario) }
if (!$Category -and !$Scenario) { $argsList += "--all" }
if ($Json) { $argsList += "--json" }

Push-Location (Join-Path $repoRoot "gateway")
try {
    & go @argsList
    if ($LASTEXITCODE -ne 0) {
        throw "payguard-arena exited with code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}
