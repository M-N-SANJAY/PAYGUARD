<#
.SYNOPSIS
    Starts or stops PAYGUARD (PostgreSQL, Go gateway, React frontend) together
    with the official Google AP2 sample services (human-present or
    human-not-present) in integrated mode with PAYGUARD_ENABLED=true.

.DESCRIPTION
    - Preserves existing PostgreSQL data on port 5433 (never resets volumes).
    - Reads secrets from environment or existing .env files without copying,
      printing, or overwriting them.
    - Tracks PIDs and process start times in .temp-ap2-runtime\processes.json
      so -Stop terminates ONLY processes launched by this script.
    - Cleans up partially started processes automatically if startup fails.
    - Strict -DryRun validates config and prints the execution plan without
      creating directories/files, running Docker, or launching/stopping processes.
    - Port allocation (zero collisions with PAYGUARD 5433/8080/5173):
        * HP  mode: Shopping Agent 8000 | Merchant 8001 | CP 8002 | MPP 8003
        * HNP mode: Agent 8180 | Merchant Trigger 8181 | CP Trigger 8182 |
                    MPP Trigger 8183 | Web Client 5174 (if installed)

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Mode hp -DryRun
    powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Mode hnp -DryRun
    powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Mode hp -MissionId MIS_AP2_HP
    powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Mode hnp -MissionId MIS_AP2_HNP
    powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Stop
#>
param(
    [ValidateSet("hp", "hnp")]
    [string]$Mode = "hp",
    [string]$Ap2Root = "C:\dev\AP2",
    [string]$MissionId = $env:PAYGUARD_MISSION_ID,
    [int]$MissionVersion = 1,
    [string]$AgentId = "AGT_AP2_SHOPPING",
    [string]$AgentKeyId = "ap2-ed25519-v1",
    [string]$AdminToken = $env:PAYGUARD_ADMIN_TOKEN,
    [string]$GatewayUrl = "http://127.0.0.1:8080",
    [string]$FrontendUrl = "http://localhost:5173",
    [switch]$Rebuild,
    [switch]$SkipPayguard,
    [switch]$SkipAp2,
    [switch]$SkipShoppingAgent,
    [switch]$DryRun,
    [switch]$Stop
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$GatewayDir = Join-Path $RepoRoot "gateway"
$WebDir = Join-Path $RepoRoot "web"
$RuntimeDir = Join-Path $RepoRoot ".temp-ap2-runtime"
$Ap2TempDb = Join-Path $RuntimeDir "ap2-temp-db"
$LogsDir = Join-Path $RuntimeDir "logs"
$PidFile = Join-Path $RuntimeDir "processes.json"

$env:PATH = "$env:USERPROFILE\.local\bin;$env:USERPROFILE\.cargo\bin;C:\Program Files\Go\bin;$env:PATH"

function Import-DotEnvFile {
    param([string]$Path)
    if (-not (Test-Path $Path)) { return }
    Get-Content $Path | ForEach-Object {
        $line = $_.Trim()
        if ($line -eq "" -or $line.StartsWith("#")) { return }
        $idx = $line.IndexOf("=")
        if ($idx -lt 1) { return }
        $name = $line.Substring(0, $idx).Trim()
        $val = $line.Substring($idx + 1).Trim().Trim('"').Trim("'")
        if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($name, "Process"))) {
            [Environment]::SetEnvironmentVariable($name, $val, "Process")
        }
    }
}

function Load-OwnedProcesses {
    if (-not (Test-Path $PidFile)) { return @() }
    try {
        $raw = Get-Content $PidFile -Raw
        if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
        $parsed = $raw | ConvertFrom-Json
        if ($parsed -is [System.Array]) { return @($parsed) }
        return @($parsed)
    } catch {
        Write-Warning "Could not parse $PidFile : $($_.Exception.Message)"
        return @()
    }
}

function Save-OwnedProcesses {
    param([array]$Entries)
    New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null
    $json = if ($Entries.Count -eq 0) { "[]" } else { $Entries | ConvertTo-Json -Depth 5 }
    Set-Content -Path $PidFile -Value $json -Encoding UTF8
}

function Stop-OwnedEntry {
    param($Entry)
    $targetPid = [int]$Entry.pid
    $name = [string]$Entry.name
    $expectedTicks = [long]$Entry.start_time_ticks
    $proc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
    if (-not $proc) {
        Write-Host "  [skip] $name (PID $targetPid already exited)" -ForegroundColor DarkGray
        return $true
    }
    try {
        $actualTicks = $proc.StartTime.ToUniversalTime().Ticks
    } catch {
        Write-Warning "  [skip] $name (PID $targetPid start time unreadable; refusing unsafe kill)"
        return $false
    }
    if ($expectedTicks -gt 0 -and $actualTicks -ne $expectedTicks) {
        Write-Warning "  [skip] $name (PID $targetPid start time mismatch; refusing to kill unrelated process)"
        return $false
    }
    & taskkill.exe /PID $targetPid /T /F 2>&1 | Out-Null
    Start-Sleep -Milliseconds 200
    Write-Host "  [stopped] $name (PID $targetPid)" -ForegroundColor Green
    return $true
}

function Stop-AllOwnedProcesses {
    param([array]$Entries)
    if ($Entries.Count -eq 0) {
        Write-Host "No script-owned processes recorded in $PidFile." -ForegroundColor DarkGray
        return
    }
    Write-Host "Stopping $($Entries.Count) script-owned process(es)..." -ForegroundColor Yellow
    # Stop in reverse launch order.
    for ($i = $Entries.Count - 1; $i -ge 0; $i--) {
        $null = Stop-OwnedEntry -Entry $Entries[$i]
    }
    if (Test-Path $PidFile) {
        Remove-Item -Path $PidFile -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Shutdown complete. PostgreSQL (port 5433) and unrelated processes were left untouched." -ForegroundColor Green
}

function Start-TrackedProcess {
    param(
        [string]$Name,
        [string]$FilePath,
        [string[]]$ArgumentList,
        [string]$WorkingDirectory,
        [int]$Port,
        [string]$LogBase
    )
    $stdoutLog = Join-Path $LogsDir "$LogBase.log"
    $stderrLog = Join-Path $LogsDir "$LogBase.err.log"
    $proc = Start-Process `
        -FilePath $FilePath `
        -ArgumentList $ArgumentList `
        -WorkingDirectory $WorkingDirectory `
        -RedirectStandardOutput $stdoutLog `
        -RedirectStandardError $stderrLog `
        -PassThru `
        -NoNewWindow
    $startTicks = 0L
    try {
        $proc.Refresh()
        $startTicks = $proc.StartTime.ToUniversalTime().Ticks
    } catch { }
    $entry = [PSCustomObject]@{
        name             = $Name
        pid              = $proc.Id
        port             = $Port
        mode             = $Mode
        start_time_ticks = $startTicks
        log_path         = $stdoutLog
        err_log_path     = $stderrLog
    }
    return [PSCustomObject]@{
        Process = $proc
        Entry   = $entry
    }
}

function Test-TcpPortOpen {
    param([string]$HostName = "127.0.0.1", [int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(500, $false)) { return $false }
        $client.EndConnect($iar)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Wait-ServiceReady {
    param(
        [string]$Name,
        $ProcessObj,
        [int]$Port,
        [string]$HealthUrl = "",
        [int]$TimeoutSeconds = 30,
        [string]$ErrLog = ""
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if ($ProcessObj -and $ProcessObj.HasExited) {
            $hint = if ($ErrLog -and (Test-Path $ErrLog)) { (Get-Content $ErrLog -Tail 15) -join "`n" } else { "(no stderr log)" }
            throw "Service '$Name' exited prematurely (exit code $($ProcessObj.ExitCode)).`nStderr tail:`n$hint"
        }
        if ($HealthUrl) {
            try {
                $resp = Invoke-WebRequest -Uri $HealthUrl -TimeoutSec 2 -UseBasicParsing
                if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 500) {
                    Write-Host "  [ready] $Name ($HealthUrl -> $($resp.StatusCode))" -ForegroundColor Green
                    return
                }
            } catch { }
        } elseif ($Port -gt 0 -and (Test-TcpPortOpen -Port $Port)) {
            Write-Host "  [ready] $Name (127.0.0.1:$Port listening)" -ForegroundColor Green
            return
        }
        Start-Sleep -Milliseconds 500
    }
    $hint = if ($ErrLog -and (Test-Path $ErrLog)) { (Get-Content $ErrLog -Tail 15) -join "`n" } else { "(no stderr log)" }
    throw "Timed out after ${TimeoutSeconds}s waiting for '$Name' on port $Port.`nStderr tail:`n$hint"
}

# --- Handle -Stop mode immediately (never touches Docker/Postgres) ---
if ($Stop) {
    Write-Host "=== PAYGUARD x Google AP2 Shutdown ===" -ForegroundColor Cyan
    if ($DryRun) {
        $existing = Load-OwnedProcesses
        Write-Host "[DryRun] Would stop $($existing.Count) recorded process(es) from $PidFile."
        foreach ($e in $existing) {
            Write-Host "  - $($e.name) (PID $($e.pid), port $($e.port), mode $($e.mode))"
        }
        exit 0
    }
    $existing = Load-OwnedProcesses
    Stop-AllOwnedProcesses -Entries $existing
    exit 0
}

# Load existing local env files without printing or overwriting already-set env vars.
Import-DotEnvFile (Join-Path $RepoRoot ".env")
Import-DotEnvFile (Join-Path $Ap2Root ".env")

if ([string]::IsNullOrWhiteSpace($AdminToken)) { $AdminToken = $env:PAYGUARD_ADMIN_TOKEN }
if ([string]::IsNullOrWhiteSpace($MissionId)) { $MissionId = $env:PAYGUARD_MISSION_ID }
$EffectiveMissionId = if ($MissionId) { $MissionId } else { "MIS_AP2_$($Mode.ToUpper())" }

$Ap2Python = Join-Path $Ap2Root ".venv\Scripts\python.exe"
$PgPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$WorkerBin = Join-Path $RepoRoot "target\debug\payguard.exe"
$GatewayBin = Join-Path $GatewayDir "payguard-gateway.exe"
$AgentPrivPath = Join-Path $RuntimeDir "agent_ed25519.seed"
$AgentPubPath = Join-Path $RuntimeDir "agent_ed25519.pub.hex"
$UserPubPath = Join-Path $Ap2TempDb "agent_provider_signing_key.pub"
$MerchantPrivPath = Join-Path $Ap2TempDb "merchant_signing_key.pem"
$MerchantPubPath = Join-Path $Ap2TempDb "merchant_signing_key.pub"
$AgentAp2PubPath = Join-Path $Ap2TempDb "agent_signing_key.pub"

# Non-colliding HNP port map (upstream defaults collide on 8080 and 5173).
$HnpAgentPort = 8180
$HnpMerchantTriggerPort = 8181
$HnpCpTriggerPort = 8182
$HnpMppTriggerPort = 8183
$HnpWebPort = 5174
$HnpWebDir = Join-Path $Ap2Root "code\samples\web-client"

# --- Strict -DryRun (zero filesystem mutations, zero Docker/process changes) ---
if ($DryRun) {
    Write-Host "=== DRY RUN: PAYGUARD x Google AP2 Integrated Startup ($($Mode.ToUpper())) ===" -ForegroundColor Cyan
    Write-Host "No directories, files, Docker containers, or processes will be created or modified."
    Write-Host ""
    Write-Host "Paths:"
    Write-Host "  PAYGUARD root : $RepoRoot"
    Write-Host "  AP2 root      : $Ap2Root (exists=$(Test-Path $Ap2Root))"
    Write-Host "  AP2 python    : $Ap2Python (exists=$(Test-Path $Ap2Python))"
    Write-Host "  Worker bin    : $WorkerBin (exists=$(Test-Path $WorkerBin))"
    Write-Host "  Gateway bin   : $GatewayBin (exists=$(Test-Path $GatewayBin))"
    Write-Host "  PID manifest  : $PidFile"
    Write-Host ""
    Write-Host "Configuration requirements (values redacted):"
    $adminState = if ([string]::IsNullOrWhiteSpace($AdminToken)) { "MISSING (required for real launch)" } else { "SET" }
    $migState = if ([string]::IsNullOrWhiteSpace($env:PAYGUARD_MIGRATOR_DATABASE_URL)) { "UNSET (migration check skipped)" } else { "SET" }
    $googleState = if (-not [string]::IsNullOrWhiteSpace($env:GOOGLE_API_KEY) -or $env:GOOGLE_GENAI_USE_VERTEXAI -eq "true") { "SET" } else { "UNSET (needed for live LLM agent chat)" }
    Write-Host "  PAYGUARD_ADMIN_TOKEN           : $adminState"
    Write-Host "  PAYGUARD_MIGRATOR_DATABASE_URL : $migState"
    Write-Host "  GOOGLE_API_KEY / Vertex AI     : $googleState"
    Write-Host "  PAYGUARD_MISSION_ID            : $EffectiveMissionId (version=$MissionVersion)"
    Write-Host "  PAYGUARD_AGENT_ID              : $AgentId (key_id=$AgentKeyId)"
    Write-Host "  PAYGUARD_ENABLED               : true"
    Write-Host ""
    Write-Host "Planned services:"
    if (-not $SkipPayguard) {
        Write-Host "  - PostgreSQL          127.0.0.1:5433 (docker compose up -d --wait; preserved)"
        Write-Host "  - PAYGUARD Go Gateway $GatewayUrl (health: $GatewayUrl/healthz)"
        Write-Host "  - PAYGUARD Frontend   $FrontendUrl"
    }
    if (-not $SkipAp2) {
        if ($Mode -eq "hp") {
            Write-Host "  - AP2 Merchant Agent  127.0.0.1:8001 (python -m roles.merchant_agent)"
            Write-Host "  - AP2 CP Agent        127.0.0.1:8002 (python -m roles.credentials_provider_agent)"
            Write-Host "  - AP2 MPP Agent       127.0.0.1:8003 (python -m roles.merchant_payment_processor_agent)"
            if (-not $SkipShoppingAgent) {
                Write-Host "  - AP2 Shopping Agent  127.0.0.1:8000 (adk web)"
            }
        } else {
            Write-Host "  - AP2 Merchant Trigger  127.0.0.1:$HnpMerchantTriggerPort (MERCHANT_TRIGGER_PORT=$HnpMerchantTriggerPort, FLOW=card)"
            Write-Host "  - AP2 CP Trigger        127.0.0.1:$HnpCpTriggerPort (CREDENTIALS_PROVIDER_TRIGGER_PORT=$HnpCpTriggerPort)"
            Write-Host "  - AP2 MPP Trigger       127.0.0.1:$HnpMppTriggerPort (MERCHANT_PAYMENT_PROCESSOR_TRIGGER_PORT=$HnpMppTriggerPort)"
            Write-Host "    -> MERCHANT_PAYMENT_PROCESSOR_INITIATE_PAYMENT_URL=http://127.0.0.1:$HnpMppTriggerPort/initiate-payment"
            Write-Host "    -> CREDENTIALS_PROVIDER_PAYMENT_RECEIPT_URL=http://127.0.0.1:$HnpCpTriggerPort/payment-receipt"
            if (-not $SkipShoppingAgent) {
                Write-Host "  - AP2 Shopping Agent v2 127.0.0.1:$HnpAgentPort (AGENT_PORT=$HnpAgentPort)"
            }
            $hasWeb = (Test-Path (Join-Path $HnpWebDir "package.json")) -and (Test-Path (Join-Path $HnpWebDir "node_modules"))
            if ($hasWeb) {
                Write-Host "  - AP2 Web Client        localhost:$HnpWebPort (VITE_FLOW=card)"
            } else {
                Write-Host "  - AP2 Web Client        [skip: node_modules not installed under $HnpWebDir]"
            }
        }
    }
    Write-Host ""
    Write-Host "Shutdown command:"
    Write-Host "  powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Stop"
    exit 0
}

# --- Real Launch ---
if (-not (Test-Path $Ap2Root)) {
    throw "AP2 repository not found at '$Ap2Root'. Pass -Ap2Root."
}
if (-not $SkipAp2 -and -not (Test-Path $Ap2Python)) {
    throw "AP2 venv python not found at '$Ap2Python'."
}
if (-not $SkipPayguard -and [string]::IsNullOrWhiteSpace($AdminToken)) {
    throw "PAYGUARD_ADMIN_TOKEN is required to launch the Go gateway. Set it in .env or pass -AdminToken."
}

# Refuse to overwrite an existing active manifest to avoid losing ownership of running PIDs.
$existingOwned = Load-OwnedProcesses
$aliveOwned = @($existingOwned | Where-Object { Get-Process -Id ([int]$_.pid) -ErrorAction SilentlyContinue })
if ($aliveOwned.Count -gt 0) {
    throw "Script-owned processes are already running ($($aliveOwned.Count) active). Run with -Stop first."
}

New-Item -ItemType Directory -Force -Path $RuntimeDir, $Ap2TempDb, $LogsDir | Out-Null
$startedEntries = @()

Write-Host "=== PAYGUARD x Google AP2 Integrated Startup ($($Mode.ToUpper())) ===" -ForegroundColor Cyan
Write-Host "PAYGUARD root : $RepoRoot"
Write-Host "AP2 root      : $Ap2Root"
Write-Host "Runtime dir   : $RuntimeDir"

try {
    # 1. Local Ed25519 keypair for AP2 agent authentication (never committed)
    if (-not (Test-Path $AgentPrivPath) -or -not (Test-Path $AgentPubPath)) {
        Write-Host "`n[1/5] Generating local dev Ed25519 keypair for $AgentId..." -ForegroundColor Yellow
        $keyPy = if (Test-Path $PgPython) { $PgPython } else { $Ap2Python }
        & $keyPy -c @"
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from pathlib import Path
priv = Ed25519PrivateKey.generate()
Path(r'$AgentPrivPath').write_text(priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex(), encoding='utf-8')
Path(r'$AgentPubPath').write_text(priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex(), encoding='utf-8')
"@
        if ($LASTEXITCODE -ne 0) { throw "Failed to generate Ed25519 agent keypair." }
    } else {
        Write-Host "`n[1/5] Reusing existing local Ed25519 keypair for $AgentId." -ForegroundColor DarkGray
    }

    # 2. PAYGUARD PostgreSQL, worker/gateway binaries, gateway & frontend
    if (-not $SkipPayguard) {
        Write-Host "`n[2/5] Ensuring PostgreSQL (127.0.0.1:5433) is up..." -ForegroundColor Yellow
        Push-Location $RepoRoot
        try {
            docker compose up -d --wait
            if ($LASTEXITCODE -ne 0) { throw "docker compose up failed." }
        } finally { Pop-Location }

        if (-not [string]::IsNullOrWhiteSpace($env:PAYGUARD_MIGRATOR_DATABASE_URL)) {
            & (Join-Path $PSScriptRoot "db-migrate.ps1") -Action up
            if ($LASTEXITCODE -ne 0) { throw "Database migration failed." }
        } else {
            Write-Host "  (PAYGUARD_MIGRATOR_DATABASE_URL not set; skipping automatic migration check.)" -ForegroundColor DarkGray
        }

        Write-Host "`n[3/5] Ensuring PAYGUARD worker & gateway binaries are built..." -ForegroundColor Yellow
        if ($Rebuild -or -not (Test-Path $WorkerBin)) {
            Push-Location $RepoRoot
            try {
                cargo build --bin payguard
                if ($LASTEXITCODE -ne 0) { throw "cargo build --bin payguard failed." }
            } finally { Pop-Location }
        }
        if ($Rebuild -or -not (Test-Path $GatewayBin)) {
            Push-Location $GatewayDir
            try {
                go build -o payguard-gateway.exe ./cmd/payguard-gateway
                if ($LASTEXITCODE -ne 0) { throw "go build payguard-gateway failed." }
            } finally { Pop-Location }
        }

        $env:PAYGUARD_ADMIN_TOKEN = $AdminToken
        $env:PAYGUARD_WORKSPACE_ROOT = $RepoRoot
        $env:PAYGUARD_WORKER_BIN = $WorkerBin
        if (Test-Path $PgPython) { $env:PAYGUARD_PYTHON_BIN = $PgPython }

        $gw = Start-TrackedProcess -Name "payguard-gateway" -FilePath $GatewayBin -ArgumentList @() -WorkingDirectory $GatewayDir -Port 8080 -LogBase "payguard-gateway"
        $startedEntries += $gw.Entry
        Save-OwnedProcesses -Entries $startedEntries
        Wait-ServiceReady -Name "payguard-gateway" -ProcessObj $gw.Process -Port 8080 -HealthUrl "$GatewayUrl/healthz" -TimeoutSeconds 20 -ErrLog $gw.Entry.err_log_path

        $web = Start-TrackedProcess -Name "payguard-web" -FilePath "npm.cmd" -ArgumentList @("run", "dev", "--", "--host", "localhost", "--port", "5173") -WorkingDirectory $WebDir -Port 5173 -LogBase "payguard-web"
        $startedEntries += $web.Entry
        Save-OwnedProcesses -Entries $startedEntries
        Wait-ServiceReady -Name "payguard-web" -ProcessObj $web.Process -Port 5173 -HealthUrl "$FrontendUrl/" -TimeoutSeconds 30 -ErrLog $web.Entry.err_log_path
    }

    # 3. Idempotent agent & merchant registration (only when gateway reachable and admin token set)
    if (-not $SkipPayguard -and -not [string]::IsNullOrWhiteSpace($AdminToken) -and (Test-Path $AgentPubPath)) {
        Write-Host "`n[4/5] Registering $AgentId and merchant_1 in PAYGUARD (idempotent)..." -ForegroundColor Yellow
        $agentPubHex = (Get-Content $AgentPubPath -Raw).Trim()
        $headers = @{ Authorization = "Bearer $AdminToken"; "Content-Type" = "application/json" }
        $agentBody = @{
            agent_id               = $AgentId
            display_name           = "Google AP2 Shopping Agent ($($Mode.ToUpper()))"
            requested_capabilities = @("payments:create")
            ed25519_key_id         = $AgentKeyId
            ed25519_public_key     = $agentPubHex
            require_ed25519        = $true
        } | ConvertTo-Json -Depth 5
        try {
            $null = Invoke-RestMethod -Method Post -Uri "$GatewayUrl/v1/agents/register" -Headers $headers -Body $agentBody -TimeoutSec 5
            Write-Host "  Registered agent $AgentId." -ForegroundColor Green
        } catch {
            $status = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
            if ($status -eq 409) { Write-Host "  Agent $AgentId already registered (409 preserved)." -ForegroundColor DarkGray }
            else { Write-Warning "  Could not register agent ${AgentId}: $($_.Exception.Message)" }
        }
        if (Test-Path $MerchantPubPath) {
            $merchantJwkRaw = (Get-Content $MerchantPubPath -Raw).Trim()
            $merchantBody = @"
{
  "merchant_id": "merchant_1",
  "display_name": "AP2 Demo Merchant",
  "canonical_domain": "demo-merchant.example",
  "registered_payee_id": "merchant_1",
  "verification_status": "VERIFIED",
  "ap2_public_jwk": $merchantJwkRaw
}
"@
            try {
                $null = Invoke-RestMethod -Method Post -Uri "$GatewayUrl/v1/merchants" -Headers $headers -Body $merchantBody -TimeoutSec 5
                Write-Host "  Registered merchant_1 with AP2 EC P-256 public JWK." -ForegroundColor Green
            } catch {
                $status = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
                if ($status -eq 409) { Write-Host "  Merchant merchant_1 already registered (409 preserved)." -ForegroundColor DarkGray }
                else { Write-Warning "  Could not register merchant_1: $($_.Exception.Message)" }
            }
        } else {
            Write-Host "  (Merchant public JWK not yet generated at $MerchantPubPath; start AP2 merchant once, then re-run to register merchant_1.)" -ForegroundColor DarkGray
        }
    }

    # 4. Launch Google AP2 services with PAYGUARD_ENABLED=true
    if (-not $SkipAp2) {
        Write-Host "`n[5/5] Starting Google AP2 $($Mode.ToUpper()) sample services (PAYGUARD_ENABLED=true)..." -ForegroundColor Yellow

        if (-not $SkipShoppingAgent -and [string]::IsNullOrWhiteSpace($env:GOOGLE_API_KEY) -and ($env:GOOGLE_GENAI_USE_VERTEXAI -ne "true")) {
            Write-Warning "GOOGLE_API_KEY is not set (and GOOGLE_GENAI_USE_VERTEXAI!=true). Live shopping agent LLM chat requires your own key."
        }

        $env:PAYGUARD_ENABLED = "true"
        $env:PAYGUARD_PYTHON_ROOT = Join-Path $RepoRoot "python"
        $env:PAYGUARD_GATEWAY_URL = $GatewayUrl
        $env:PAYGUARD_FRONTEND_URL = $FrontendUrl
        $env:PAYGUARD_AGENT_ID = $AgentId
        $env:PAYGUARD_AGENT_KEY_ID = $AgentKeyId
        $env:PAYGUARD_AGENT_ED25519_PRIVATE_KEY_PATH = $AgentPrivPath
        $env:PAYGUARD_MISSION_ID = $EffectiveMissionId
        $env:PAYGUARD_MISSION_VERSION = "$MissionVersion"
        $env:PAYGUARD_USER_PUBLIC_JWK_PATH = $UserPubPath
        $env:PAYGUARD_MERCHANT_PUBLIC_JWK_PATH = $MerchantPubPath
        $env:PAYGUARD_AGENT_AP2_PUBLIC_JWK_PATH = $AgentAp2PubPath
        $env:TEMP_DB_DIR = $Ap2TempDb
        $env:LOGS_DIR = $LogsDir
        $env:AGENT_PROVIDER_PUBLIC_KEY_PATH = $UserPubPath
        $env:MERCHANT_SIGNING_KEY_PATH = $MerchantPrivPath
        $env:MERCHANT_PUBLIC_KEY_PATH = $MerchantPubPath
        $env:AGENT_PUBLIC_KEY_PATH = $AgentAp2PubPath

        if ($Mode -eq "hp") {
            $env:PAYMENT_METHOD = "CARD"
            $env:PAYGUARD_SKIP_MOCK_OTP = "true"

            $m = Start-TrackedProcess -Name "ap2-hp-merchant" -FilePath $Ap2Python -ArgumentList @("-m", "roles.merchant_agent") -WorkingDirectory $Ap2Root -Port 8001 -LogBase "ap2-hp-merchant"
            $startedEntries += $m.Entry; Save-OwnedProcesses -Entries $startedEntries
            Wait-ServiceReady -Name "ap2-hp-merchant" -ProcessObj $m.Process -Port 8001 -TimeoutSeconds 30 -ErrLog $m.Entry.err_log_path

            $cp = Start-TrackedProcess -Name "ap2-hp-cp" -FilePath $Ap2Python -ArgumentList @("-m", "roles.credentials_provider_agent") -WorkingDirectory $Ap2Root -Port 8002 -LogBase "ap2-hp-cp"
            $startedEntries += $cp.Entry; Save-OwnedProcesses -Entries $startedEntries
            Wait-ServiceReady -Name "ap2-hp-cp" -ProcessObj $cp.Process -Port 8002 -TimeoutSeconds 30 -ErrLog $cp.Entry.err_log_path

            $mpp = Start-TrackedProcess -Name "ap2-hp-mpp" -FilePath $Ap2Python -ArgumentList @("-m", "roles.merchant_payment_processor_agent") -WorkingDirectory $Ap2Root -Port 8003 -LogBase "ap2-hp-mpp"
            $startedEntries += $mpp.Entry; Save-OwnedProcesses -Entries $startedEntries
            Wait-ServiceReady -Name "ap2-hp-mpp" -ProcessObj $mpp.Process -Port 8003 -TimeoutSeconds 30 -ErrLog $mpp.Entry.err_log_path

            if (-not $SkipShoppingAgent) {
                $adkExe = Join-Path $Ap2Root ".venv\Scripts\adk.exe"
                if (Test-Path $adkExe) {
                    $rolesDir = Join-Path $Ap2Root "code\samples\python\src\roles"
                    $adk = Start-TrackedProcess -Name "ap2-hp-shopping-agent" -FilePath $adkExe -ArgumentList @("web", "--host", "127.0.0.1", "--port", "8000", $rolesDir) -WorkingDirectory $Ap2Root -Port 8000 -LogBase "ap2-hp-adk"
                    $startedEntries += $adk.Entry; Save-OwnedProcesses -Entries $startedEntries
                    Wait-ServiceReady -Name "ap2-hp-shopping-agent" -ProcessObj $adk.Process -Port 8000 -HealthUrl "http://127.0.0.1:8000/" -TimeoutSeconds 45 -ErrLog $adk.Entry.err_log_path
                } else {
                    Write-Warning "adk.exe not found at $adkExe; skipping Shopping Agent UI."
                }
            }
        } else {
            # HNP non-colliding ports and exact env vars read by upstream trigger servers.
            $env:FLOW = "card"
            $env:MERCHANT_TRIGGER_STATE_PATH = Join-Path $Ap2TempDb "merchant_trigger_state.json"
            $env:AP2_TOKEN_STORE_PATH = Join-Path $Ap2TempDb "ap2_token_store.json"
            $env:MERCHANT_INVENTORY_PATH = Join-Path $Ap2TempDb "merchant_inventory.json"
            $env:MERCHANT_TRIGGER_PORT = "$HnpMerchantTriggerPort"
            $env:CREDENTIALS_PROVIDER_TRIGGER_PORT = "$HnpCpTriggerPort"
            $env:MERCHANT_PAYMENT_PROCESSOR_TRIGGER_PORT = "$HnpMppTriggerPort"
            $env:AGENT_PORT = "$HnpAgentPort"
            $env:MERCHANT_PAYMENT_PROCESSOR_INITIATE_PAYMENT_URL = "http://127.0.0.1:$HnpMppTriggerPort/initiate-payment"
            $env:CREDENTIALS_PROVIDER_PAYMENT_RECEIPT_URL = "http://127.0.0.1:$HnpCpTriggerPort/payment-receipt"

            $merchantDir = Join-Path $Ap2Root "code\samples\python\src\roles\merchant_agent_mcp"
            $cpDir = Join-Path $Ap2Root "code\samples\python\src\roles\credentials_provider_mcp"
            $mppDir = Join-Path $Ap2Root "code\samples\python\src\roles\merchant_payment_processor_mcp"
            $agentDir = Join-Path $Ap2Root "code\samples\python\src\roles\shopping_agent_v2"

            $hnpM = Start-TrackedProcess -Name "ap2-hnp-merchant-trigger" -FilePath $Ap2Python -ArgumentList @("trigger_server.py") -WorkingDirectory $merchantDir -Port $HnpMerchantTriggerPort -LogBase "ap2-hnp-merchant"
            $startedEntries += $hnpM.Entry; Save-OwnedProcesses -Entries $startedEntries
            Wait-ServiceReady -Name "ap2-hnp-merchant-trigger" -ProcessObj $hnpM.Process -Port $HnpMerchantTriggerPort -TimeoutSeconds 25 -ErrLog $hnpM.Entry.err_log_path

            $hnpCp = Start-TrackedProcess -Name "ap2-hnp-cp-trigger" -FilePath $Ap2Python -ArgumentList @("trigger_server.py") -WorkingDirectory $cpDir -Port $HnpCpTriggerPort -LogBase "ap2-hnp-cp"
            $startedEntries += $hnpCp.Entry; Save-OwnedProcesses -Entries $startedEntries
            Wait-ServiceReady -Name "ap2-hnp-cp-trigger" -ProcessObj $hnpCp.Process -Port $HnpCpTriggerPort -TimeoutSeconds 25 -ErrLog $hnpCp.Entry.err_log_path

            $hnpMpp = Start-TrackedProcess -Name "ap2-hnp-mpp-trigger" -FilePath $Ap2Python -ArgumentList @("trigger_server.py") -WorkingDirectory $mppDir -Port $HnpMppTriggerPort -LogBase "ap2-hnp-mpp"
            $startedEntries += $hnpMpp.Entry; Save-OwnedProcesses -Entries $startedEntries
            Wait-ServiceReady -Name "ap2-hnp-mpp-trigger" -ProcessObj $hnpMpp.Process -Port $HnpMppTriggerPort -TimeoutSeconds 25 -ErrLog $hnpMpp.Entry.err_log_path

            if (-not $SkipShoppingAgent) {
                $hnpAgent = Start-TrackedProcess -Name "ap2-hnp-shopping-agent" -FilePath $Ap2Python -ArgumentList @("run_server.py") -WorkingDirectory $agentDir -Port $HnpAgentPort -LogBase "ap2-hnp-agent"
                $startedEntries += $hnpAgent.Entry; Save-OwnedProcesses -Entries $startedEntries
                Wait-ServiceReady -Name "ap2-hnp-shopping-agent" -ProcessObj $hnpAgent.Process -Port $HnpAgentPort -HealthUrl "http://127.0.0.1:$HnpAgentPort/a2a/shopping_agent/.well-known/agent-card.json" -TimeoutSeconds 60 -ErrLog $hnpAgent.Entry.err_log_path
            }

            $hasWeb = (Test-Path (Join-Path $HnpWebDir "package.json")) -and (Test-Path (Join-Path $HnpWebDir "node_modules"))
            if ($hasWeb) {
                $env:VITE_FLOW = "card"
                $hnpWeb = Start-TrackedProcess -Name "ap2-hnp-web-client" -FilePath "npm.cmd" -ArgumentList @("run", "dev", "--", "--host", "localhost", "--port", "$HnpWebPort") -WorkingDirectory $HnpWebDir -Port $HnpWebPort -LogBase "ap2-hnp-web"
                $startedEntries += $hnpWeb.Entry; Save-OwnedProcesses -Entries $startedEntries
                Wait-ServiceReady -Name "ap2-hnp-web-client" -ProcessObj $hnpWeb.Process -Port $HnpWebPort -HealthUrl "http://localhost:$HnpWebPort/" -TimeoutSeconds 30 -ErrLog $hnpWeb.Entry.err_log_path
            }
        }
    }

    Write-Host "`n=== All requested services are healthy ($($startedEntries.Count) tracked) ===" -ForegroundColor Green
    Write-Host "PID manifest : $PidFile"
    Write-Host "Logs         : $LogsDir"
    Write-Host "Stop command : powershell -ExecutionPolicy Bypass -File scripts/start-ap2-integrated.ps1 -Stop"
    Write-Host ""
    Write-Host "Consumer Passkey Setup:"
    Write-Host "1. Open $FrontendUrl (use 'localhost' for WebAuthn RP ID)."
    Write-Host "2. Sign in with your passkey and grant 'payments:create' to '$AgentId'."
    Write-Host "3. Create a Mission (e.g. '$EffectiveMissionId', currency USD, merchant 'merchant_1', payee 'merchant_1', require AP2 evidence)."
} catch {
    Write-Host "`nStartup failed: $($_.Exception.Message)" -ForegroundColor Red
    if ($startedEntries.Count -gt 0) {
        Write-Host "Rolling back $($startedEntries.Count) process(es) started in this run..." -ForegroundColor Yellow
        Stop-AllOwnedProcesses -Entries $startedEntries
    }
    exit 1
}
