<#
.SYNOPSIS
    Starts or stops KYNEX (PostgreSQL, Go gateway, React frontend) together
    with the official Google AP2 sample services (human-present or
    human-not-present) in integrated mode with KYNEX_ENABLED=true.

.DESCRIPTION
    - Preserves existing PostgreSQL data on port 5433 (never resets volumes).
    - Reads secrets from environment or existing .env files without copying,
      printing, or overwriting them.
    - Tracks PIDs and process start times in .temp-ap2-runtime\processes.json
      so -Stop terminates ONLY processes launched by this script.
    - Cleans up partially started processes automatically if startup fails.
    - Strict -DryRun validates config and prints the execution plan without
      creating directories/files, running Docker, or launching/stopping processes.
    - Port allocation (zero collisions with KYNEX 5433/8080/5173):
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
    [string]$MissionId = $env:KYNEX_MISSION_ID,
    [int]$MissionVersion = 1,
    [string]$AgentId = "AGT_AP2_SHOPPING",
    [string]$AgentKeyId = "ap2-ed25519-v1",
    [string]$AdminToken = $env:KYNEX_ADMIN_TOKEN,
    [string]$GatewayUrl = "http://127.0.0.1:8080",
    [string]$FrontendUrl = "http://localhost:5173",
    [switch]$Rebuild,
    [switch]$SkipKynex,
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
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        & taskkill.exe /PID $targetPid /T /F 2>&1 | Out-Null
    } finally {
        $ErrorActionPreference = $prevEap
    }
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
    $startParams = @{
        FilePath               = $FilePath
        WorkingDirectory       = $WorkingDirectory
        RedirectStandardOutput = $stdoutLog
        RedirectStandardError  = $stderrLog
        PassThru               = $true
        NoNewWindow            = $true
    }
    if ($ArgumentList -and $ArgumentList.Count -gt 0) {
        $startParams.ArgumentList = $ArgumentList
    }
    $proc = Start-Process @startParams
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

function Assert-PortsFree {
    param([int[]]$Ports)
    $conflicts = @()
    foreach ($port in $Ports) {
        if ($port -le 0) { continue }
        if (Test-TcpPortOpen -Port $port) {
            $owner = "unknown"
            try {
                $conn = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($conn) {
                    $proc = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
                    $pName = if ($proc) { $proc.ProcessName } else { "unknown" }
                    $owner = "PID $($conn.OwningProcess) ($pName)"
                }
            } catch { }
            $conflicts += "port $port (in use by $owner)"
        }
    }
    if ($conflicts.Count -gt 0) {
        throw "Target port(s) already occupied: $($conflicts -join '; '). Stop the existing process(es) first (unrelated processes will not be killed automatically)."
    }
}

function Wait-ServiceReady {
    param(
        [string]$Name,
        $ProcessObj,
        [int]$Port,
        [string]$HealthUrl = "",
        [string]$RequiredSubstring = "",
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
                if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 400) {
                    if ([string]::IsNullOrEmpty($RequiredSubstring) -or $resp.Content.Contains($RequiredSubstring)) {
                        if ($ProcessObj -and $ProcessObj.HasExited) {
                            throw "Service '$Name' responded but exited immediately (exit code $($ProcessObj.ExitCode))."
                        }
                        Write-Host "  [ready] $Name ($HealthUrl -> $($resp.StatusCode))" -ForegroundColor Green
                        return $resp.Content
                    }
                }
            } catch { }
        } elseif ($Port -gt 0 -and (Test-TcpPortOpen -Port $Port)) {
            Write-Host "  [ready] $Name (127.0.0.1:$Port listening)" -ForegroundColor Green
            return ""
        }
        Start-Sleep -Milliseconds 500
    }
    $hint = if ($ErrLog -and (Test-Path $ErrLog)) { (Get-Content $ErrLog -Tail 15) -join "`n" } else { "(no stderr log)" }
    throw "Timed out after ${TimeoutSeconds}s waiting for '$Name' on port $Port ($HealthUrl).`nStderr tail:`n$hint"
}

# --- Handle -Stop mode immediately (never touches Docker/Postgres) ---
if ($Stop) {
    Write-Host "=== KYNEX x Google AP2 Shutdown ===" -ForegroundColor Cyan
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

if ([string]::IsNullOrWhiteSpace($AdminToken)) { $AdminToken = $env:KYNEX_ADMIN_TOKEN }
if ([string]::IsNullOrWhiteSpace($MissionId)) { $MissionId = $env:KYNEX_MISSION_ID }
$EffectiveMissionId = if ($MissionId) { $MissionId } else { "MIS_AP2_$($Mode.ToUpper())" }
$EffectivePgDb = if (-not [string]::IsNullOrWhiteSpace($env:KYNEX_PG_DB)) {
    $env:KYNEX_PG_DB.Trim()
} else {
    "kynex"
}
$PgPort = if (-not [string]::IsNullOrWhiteSpace($env:KYNEX_PG_PORT)) { $env:KYNEX_PG_PORT.Trim() } else { "5433" }
$HasDatabaseUrlOverride = -not [string]::IsNullOrWhiteSpace($env:KYNEX_DATABASE_URL)
$HasMigratorUrlOverride = -not [string]::IsNullOrWhiteSpace($env:KYNEX_MIGRATOR_DATABASE_URL)

$Ap2Python = Join-Path $Ap2Root ".venv\Scripts\python.exe"
$PgPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$AdkExe = Join-Path $Ap2Root ".venv\Scripts\adk.exe"
$WorkerBin = Join-Path $RepoRoot "target\debug\kynex.exe"
$GatewayBin = Join-Path $GatewayDir "kynex-gateway.exe"
$AgentPrivPath = Join-Path $RuntimeDir "agent_ed25519.seed"
$AgentPubPath = Join-Path $RuntimeDir "agent_ed25519.pub.hex"
$UserPrivPath = Join-Path $Ap2TempDb "agent_provider_signing_key.pem"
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
    Write-Host "=== DRY RUN: KYNEX x Google AP2 Integrated Startup ($($Mode.ToUpper())) ===" -ForegroundColor Cyan
    Write-Host "No directories, files, Docker containers, or processes will be created or modified."
    Write-Host ""
    Write-Host "Paths:"
    Write-Host "  KYNEX root : $RepoRoot"
    Write-Host "  AP2 root      : $Ap2Root (exists=$(Test-Path $Ap2Root))"
    Write-Host "  AP2 python    : $Ap2Python (exists=$(Test-Path $Ap2Python))"
    Write-Host "  Worker bin    : $WorkerBin (exists=$(Test-Path $WorkerBin))"
    Write-Host "  Gateway bin   : $GatewayBin (exists=$(Test-Path $GatewayBin))"
    Write-Host "  PID manifest  : $PidFile"
    Write-Host ""
    Write-Host "Configuration requirements (values redacted):"
    $adminState = if ([string]::IsNullOrWhiteSpace($AdminToken)) { "MISSING (required for real launch)" } else { "SET" }
    $dbState = if ($HasDatabaseUrlOverride) { "SET" } else { "DEFAULT (local docker-compose postgres on 127.0.0.1:$PgPort/$EffectivePgDb)" }
    $migState = if ($HasMigratorUrlOverride) { "SET" } else { "DEFAULT (local docker-compose migrator on 127.0.0.1:$PgPort/$EffectivePgDb)" }
    $googleState = if (-not [string]::IsNullOrWhiteSpace($env:GOOGLE_API_KEY) -or ($env:GOOGLE_GENAI_USE_VERTEXAI -eq "true")) { "SET" } else { "UNSET (required for live LLM agent chat)" }
    Write-Host "  KYNEX_ADMIN_TOKEN           : $adminState"
    Write-Host "  KYNEX_DATABASE_URL          : $dbState"
    Write-Host "  KYNEX_MIGRATOR_DATABASE_URL : $migState"
    Write-Host "  GOOGLE_API_KEY / Vertex AI     : $googleState"
    Write-Host "  KYNEX_MISSION_ID            : $EffectiveMissionId (version=$MissionVersion)"
    Write-Host "  KYNEX_AGENT_ID              : $AgentId (key_id=$AgentKeyId)"
    Write-Host "  KYNEX_ENABLED               : true"
    Write-Host ""
    Write-Host "Planned services:"
    if (-not $SkipKynex) {
        Write-Host "  - PostgreSQL          127.0.0.1:$PgPort (db=$EffectivePgDb; docker compose up -d --wait; preserved)"
        Write-Host "  - KYNEX Go Gateway $GatewayUrl (health: $GatewayUrl/healthz; requires database_status=ok & evidence_store_status=ready)"
        Write-Host "  - KYNEX Frontend   $FrontendUrl"
    }
    if (-not $SkipAp2) {
        if ($Mode -eq "hp") {
            Write-Host "  - AP2 Merchant Agent  127.0.0.1:8001 (python -m roles.merchant_agent)"
            Write-Host "  - AP2 CP Agent        127.0.0.1:8002 (python -m roles.credentials_provider_agent)"
            Write-Host "  - AP2 MPP Agent       127.0.0.1:8003 (python -m roles.merchant_payment_processor_agent)"
            if (-not $SkipShoppingAgent) {
                Write-Host "  - AP2 Shopping Agent  127.0.0.1:8000 (adk web; health: http://127.0.0.1:8000/list-apps)"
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
if (-not $SkipKynex -and [string]::IsNullOrWhiteSpace($AdminToken)) {
    throw "KYNEX_ADMIN_TOKEN is required to launch the Go gateway. Set it in .env or pass -AdminToken."
}
if (-not $SkipAp2 -and -not $SkipShoppingAgent) {
    if ($Mode -eq "hp" -and -not (Test-Path $AdkExe)) {
        throw "Required Google ADK executable not found at '$AdkExe'. Install AP2 sample dependencies or pass -SkipShoppingAgent."
    }
    if ([string]::IsNullOrWhiteSpace($env:GOOGLE_API_KEY) -and ($env:GOOGLE_GENAI_USE_VERTEXAI -ne "true")) {
        throw "GOOGLE_API_KEY (or GOOGLE_GENAI_USE_VERTEXAI=true) is required for live Google AP2 Shopping Agent chat. Configure it in C:\dev\AP2\.env or environment, or pass -SkipShoppingAgent for headless trigger testing."
    }
}

# Refuse to launch over occupied ports so Wait-ServiceReady never hits stale processes.
$requiredPorts = @()
if (-not $SkipKynex) {
    $requiredPorts += @(8080, 5173)
}
if (-not $SkipAp2) {
    if ($Mode -eq "hp") {
        $requiredPorts += @(8001, 8002, 8003)
        if (-not $SkipShoppingAgent) { $requiredPorts += 8000 }
    } else {
        $requiredPorts += @($HnpMerchantTriggerPort, $HnpCpTriggerPort, $HnpMppTriggerPort)
        if (-not $SkipShoppingAgent) { $requiredPorts += $HnpAgentPort }
        $hasWebPre = (Test-Path (Join-Path $HnpWebDir "package.json")) -and (Test-Path (Join-Path $HnpWebDir "node_modules"))
        if ($hasWebPre) { $requiredPorts += $HnpWebPort }
    }
}
Assert-PortsFree -Ports $requiredPorts

# Refuse to overwrite an existing active manifest to avoid losing ownership of running PIDs.
$existingOwned = Load-OwnedProcesses
$aliveOwned = @($existingOwned | Where-Object { Get-Process -Id ([int]$_.pid) -ErrorAction SilentlyContinue })
if ($aliveOwned.Count -gt 0) {
    throw "Script-owned processes are already running ($($aliveOwned.Count) active). Run with -Stop first."
}

New-Item -ItemType Directory -Force -Path $RuntimeDir, $Ap2TempDb, $LogsDir | Out-Null
$startedEntries = @()

Write-Host "=== KYNEX x Google AP2 Integrated Startup ($($Mode.ToUpper())) ===" -ForegroundColor Cyan
Write-Host "KYNEX root : $RepoRoot"
Write-Host "AP2 root      : $Ap2Root"
Write-Host "Runtime dir   : $RuntimeDir"

try {
    # 1. Local Ed25519 keypair + AP2 EC P-256 user/merchant keys (never committed)
    $keyPy = if (Test-Path $PgPython) { $PgPython } else { $Ap2Python }
    if (-not (Test-Path $AgentPrivPath) -or -not (Test-Path $AgentPubPath)) {
        Write-Host "`n[1/5] Generating local dev Ed25519 keypair for $AgentId..." -ForegroundColor Yellow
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

    if (-not (Test-Path $MerchantPrivPath) -or -not (Test-Path $MerchantPubPath) -or -not (Test-Path $UserPrivPath) -or -not (Test-Path $UserPubPath)) {
        Write-Host "  Ensuring local AP2 EC P-256 signing keys exist under $Ap2TempDb..." -ForegroundColor Yellow
        & $Ap2Python -c @"
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption, load_pem_private_key
from pathlib import Path

def ensure_ec(priv_path_s, pub_path_s):
    priv_p = Path(priv_path_s)
    pub_p = Path(pub_path_s)
    if priv_p.exists():
        priv = load_pem_private_key(priv_p.read_bytes(), password=None)
    else:
        priv = ec.generate_private_key(ec.SECP256R1())
        priv_p.parent.mkdir(parents=True, exist_ok=True)
        priv_p.write_bytes(priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    if not pub_p.exists():
        pub_p.write_bytes(priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))

ensure_ec(r'$MerchantPrivPath', r'$MerchantPubPath')
ensure_ec(r'$UserPrivPath', r'$UserPubPath')
"@
        if ($LASTEXITCODE -ne 0) { throw "Failed to bootstrap AP2 EC P-256 keys." }
    }

    # 2. KYNEX PostgreSQL, worker/gateway binaries, gateway & frontend
    if (-not $SkipKynex) {
        if (-not ($HasDatabaseUrlOverride -and $HasMigratorUrlOverride)) {
            Write-Host "`n[2/5] Ensuring PostgreSQL (127.0.0.1:$PgPort, db=$EffectivePgDb) is up..." -ForegroundColor Yellow
            Push-Location $RepoRoot
            try {
                docker compose up -d --wait
                if ($LASTEXITCODE -ne 0) { throw "docker compose up failed." }
            } finally { Pop-Location }
        } else {
            Write-Host "`n[2/5] Using explicit KYNEX_DATABASE_URL / KYNEX_MIGRATOR_DATABASE_URL overrides (skipping docker compose up)." -ForegroundColor DarkGray
        }

        $PgAppUser = if (-not [string]::IsNullOrWhiteSpace($env:KYNEX_DB_APP_USER)) { $env:KYNEX_DB_APP_USER } else { "kynex_app" }
        $PgAppPass = if (-not [string]::IsNullOrWhiteSpace($env:KYNEX_DB_APP_PASSWORD)) { $env:KYNEX_DB_APP_PASSWORD } else { "kynex_dev_app_change_me" }
        $PgMigUser = if (-not [string]::IsNullOrWhiteSpace($env:KYNEX_PG_MIGRATOR_USER)) { $env:KYNEX_PG_MIGRATOR_USER } else { "kynex_migrator" }
        $PgMigPass = if (-not [string]::IsNullOrWhiteSpace($env:KYNEX_PG_MIGRATOR_PASSWORD)) { $env:KYNEX_PG_MIGRATOR_PASSWORD } else { "kynex_dev_migrator_change_me" }

        if ([string]::IsNullOrWhiteSpace($env:KYNEX_DATABASE_URL)) {
            $env:KYNEX_DATABASE_URL = "postgres://${PgAppUser}:${PgAppPass}@127.0.0.1:${PgPort}/${EffectivePgDb}?sslmode=disable"
        }
        if ([string]::IsNullOrWhiteSpace($env:KYNEX_MIGRATOR_DATABASE_URL)) {
            $env:KYNEX_MIGRATOR_DATABASE_URL = "postgres://${PgMigUser}:${PgMigPass}@127.0.0.1:${PgPort}/${EffectivePgDb}?sslmode=disable"
        }

        & (Join-Path $PSScriptRoot "db-migrate.ps1") -Action up
        if ($LASTEXITCODE -ne 0) {
            if (-not $HasMigratorUrlOverride) {
                throw "Database migration failed. If your existing kynex_pgdata volume was initialized with custom role passwords, set KYNEX_DATABASE_URL and KYNEX_MIGRATOR_DATABASE_URL (or KYNEX_DB_APP_PASSWORD / KYNEX_PG_MIGRATOR_PASSWORD) before running this script."
            }
            throw "Database migration failed."
        }

        Write-Host "`n[3/5] Ensuring KYNEX worker & gateway binaries are built..." -ForegroundColor Yellow
        if ($Rebuild -or -not (Test-Path $WorkerBin)) {
            Push-Location $RepoRoot
            try {
                cargo build --bin kynex
                if ($LASTEXITCODE -ne 0) { throw "cargo build --bin kynex failed." }
            } finally { Pop-Location }
        }
        if ($Rebuild -or -not (Test-Path $GatewayBin)) {
            Push-Location $GatewayDir
            try {
                go build -o kynex-gateway.exe ./cmd/kynex-gateway
                if ($LASTEXITCODE -ne 0) { throw "go build kynex-gateway failed." }
            } finally { Pop-Location }
        }

        $env:KYNEX_ADMIN_TOKEN = $AdminToken
        $env:KYNEX_WORKSPACE_ROOT = $RepoRoot
        $env:KYNEX_WORKER_BIN = $WorkerBin
        if (Test-Path $PgPython) { $env:KYNEX_PYTHON_BIN = $PgPython }

        $gw = Start-TrackedProcess -Name "kynex-gateway" -FilePath $GatewayBin -ArgumentList @() -WorkingDirectory $GatewayDir -Port 8080 -LogBase "kynex-gateway"
        $startedEntries += $gw.Entry
        Save-OwnedProcesses -Entries $startedEntries
        $healthBody = Wait-ServiceReady -Name "kynex-gateway" -ProcessObj $gw.Process -Port 8080 -HealthUrl "$GatewayUrl/healthz" -TimeoutSeconds 25 -ErrLog $gw.Entry.err_log_path
        $healthJson = $healthBody | ConvertFrom-Json
        if ($healthJson.database_status -ne "ok" -or $healthJson.evidence_store_status -ne "ready") {
            throw "kynex-gateway started in degraded mode (database_status=$($healthJson.database_status), evidence_store_status=$($healthJson.evidence_store_status)). Expected ok / ready."
        }
        Write-Host "  [verified] PostgreSQL & VPEB evidence store ready." -ForegroundColor Green

        $web = Start-TrackedProcess -Name "kynex-web" -FilePath "npm.cmd" -ArgumentList @("run", "dev", "--", "--host", "localhost", "--port", "5173") -WorkingDirectory $WebDir -Port 5173 -LogBase "kynex-web"
        $startedEntries += $web.Entry
        Save-OwnedProcesses -Entries $startedEntries
        $null = Wait-ServiceReady -Name "kynex-web" -ProcessObj $web.Process -Port 5173 -HealthUrl "$FrontendUrl/" -TimeoutSeconds 30 -ErrLog $web.Entry.err_log_path
    }

    # 3. Idempotent agent & merchant registration (only when gateway reachable and admin token set)
    if (-not $SkipKynex -and -not [string]::IsNullOrWhiteSpace($AdminToken) -and (Test-Path $AgentPubPath)) {
        Write-Host "`n[4/5] Registering $AgentId and merchant_1 in KYNEX (idempotent)..." -ForegroundColor Yellow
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
            if ($status -eq 409) {
                Write-Host "  Agent $AgentId already registered (syncing key $AgentKeyId if missing)." -ForegroundColor DarkGray
                $addKeyBody = @{
                    key_id             = $AgentKeyId
                    ed25519_public_key = $agentPubHex
                } | ConvertTo-Json -Depth 3
                try {
                    $null = Invoke-RestMethod -Method Post -Uri "$GatewayUrl/v1/agents/$AgentId/keys" -Headers $headers -Body $addKeyBody -TimeoutSec 5
                    Write-Host "  Synced Ed25519 key $AgentKeyId for $AgentId." -ForegroundColor Green
                } catch {
                    $kStatus = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
                    if ($kStatus -eq 409) { Write-Host "  Agent key $AgentKeyId already active (409 preserved)." -ForegroundColor DarkGray }
                    else { throw "Failed to sync Ed25519 key $AgentKeyId for ${AgentId}: $($_.Exception.Message)" }
                }
            } else {
                throw "Could not register agent ${AgentId}: $($_.Exception.Message)"
            }
        }
        if (Test-Path $MerchantPubPath) {
            $merchantJwkRaw = (& $Ap2Python -c @"
import json
from pathlib import Path
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from jwcrypto.jwk import JWK
pub = load_pem_public_key(Path(r'$MerchantPubPath').read_bytes())
jwk = json.loads(JWK.from_pyca(pub).export_public())
jwk = {k: v for k, v in jwk.items() if k in ('kty', 'crv', 'x', 'y', 'use', 'alg')}
jwk['kid'] = 'merchant-key-1'
assert jwk.get('kty') == 'EC' and jwk.get('crv') == 'P-256' and 'd' not in jwk
print(json.dumps(jwk))
"@).Trim()
            if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($merchantJwkRaw)) {
                throw "Failed to convert $MerchantPubPath to EC P-256 public JSON JWK."
            }
            $merchantBody = @"
{
  "merchant_id": "merchant_1",
  "display_name": "Generic Merchant",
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
                if ($status -eq 409) {
                    $syncBody = "{`"ap2_public_jwk`": $merchantJwkRaw}"
                    $null = Invoke-RestMethod -Method Post -Uri "$GatewayUrl/v1/merchants/merchant_1/ap2-key" -Headers $headers -Body $syncBody -TimeoutSec 5
                    Write-Host "  Synced AP2 EC P-256 public JWK on existing merchant_1." -ForegroundColor Green
                } else {
                    throw "Could not register merchant_1: $($_.Exception.Message)"
                }
            }
        }
    }

    # 4. Launch Google AP2 services with KYNEX_ENABLED=true
    if (-not $SkipAp2) {
        Write-Host "`n[5/5] Starting Google AP2 $($Mode.ToUpper()) sample services (KYNEX_ENABLED=true)..." -ForegroundColor Yellow

        if (-not $SkipShoppingAgent -and [string]::IsNullOrWhiteSpace($env:GOOGLE_API_KEY) -and ($env:GOOGLE_GENAI_USE_VERTEXAI -ne "true")) {
            Write-Warning "GOOGLE_API_KEY is not set (and GOOGLE_GENAI_USE_VERTEXAI!=true). Live shopping agent LLM chat requires your own key."
        }

        $env:KYNEX_ENABLED = "true"
        $env:KYNEX_PYTHON_ROOT = Join-Path $RepoRoot "python"
        $env:KYNEX_GATEWAY_URL = $GatewayUrl
        $env:KYNEX_FRONTEND_URL = $FrontendUrl
        $env:KYNEX_AGENT_ID = $AgentId
        $env:KYNEX_AGENT_KEY_ID = $AgentKeyId
        $env:KYNEX_AGENT_ED25519_PRIVATE_KEY_PATH = $AgentPrivPath
        $env:KYNEX_MISSION_ID = $EffectiveMissionId
        $env:KYNEX_MISSION_VERSION = "$MissionVersion"
        $env:KYNEX_USER_PUBLIC_JWK_PATH = $UserPubPath
        $env:KYNEX_MERCHANT_PUBLIC_JWK_PATH = $MerchantPubPath
        $env:KYNEX_AGENT_AP2_PUBLIC_JWK_PATH = $AgentAp2PubPath
        $env:TEMP_DB_DIR = $Ap2TempDb
        $env:LOGS_DIR = $LogsDir
        $env:AGENT_PROVIDER_PUBLIC_KEY_PATH = $UserPubPath
        $env:MERCHANT_SIGNING_KEY_PATH = $MerchantPrivPath
        $env:MERCHANT_PUBLIC_KEY_PATH = $MerchantPubPath
        $env:AGENT_PUBLIC_KEY_PATH = $AgentAp2PubPath

        if ($Mode -eq "hp") {
            $env:PAYMENT_METHOD = "CARD"
            $env:KYNEX_SKIP_MOCK_OTP = "true"

            $m = Start-TrackedProcess -Name "ap2-hp-merchant" -FilePath $Ap2Python -ArgumentList @("-m", "roles.merchant_agent") -WorkingDirectory $Ap2Root -Port 8001 -LogBase "ap2-hp-merchant"
            $startedEntries += $m.Entry; Save-OwnedProcesses -Entries $startedEntries
            $null = Wait-ServiceReady -Name "ap2-hp-merchant" -ProcessObj $m.Process -Port 8001 -HealthUrl "http://127.0.0.1:8001/a2a/merchant_agent/.well-known/agent-card.json" -RequiredSubstring "merchant_agent" -TimeoutSeconds 45 -ErrLog $m.Entry.err_log_path

            $cp = Start-TrackedProcess -Name "ap2-hp-cp" -FilePath $Ap2Python -ArgumentList @("-m", "roles.credentials_provider_agent") -WorkingDirectory $Ap2Root -Port 8002 -LogBase "ap2-hp-cp"
            $startedEntries += $cp.Entry; Save-OwnedProcesses -Entries $startedEntries
            $null = Wait-ServiceReady -Name "ap2-hp-cp" -ProcessObj $cp.Process -Port 8002 -HealthUrl "http://127.0.0.1:8002/a2a/credentials_provider/.well-known/agent-card.json" -RequiredSubstring "credentials_provider" -TimeoutSeconds 45 -ErrLog $cp.Entry.err_log_path

            $mpp = Start-TrackedProcess -Name "ap2-hp-mpp" -FilePath $Ap2Python -ArgumentList @("-m", "roles.merchant_payment_processor_agent") -WorkingDirectory $Ap2Root -Port 8003 -LogBase "ap2-hp-mpp"
            $startedEntries += $mpp.Entry; Save-OwnedProcesses -Entries $startedEntries
            $null = Wait-ServiceReady -Name "ap2-hp-mpp" -ProcessObj $mpp.Process -Port 8003 -HealthUrl "http://127.0.0.1:8003/a2a/merchant_payment_processor_agent/.well-known/agent-card.json" -RequiredSubstring "merchant_payment_processor_agent" -TimeoutSeconds 45 -ErrLog $mpp.Entry.err_log_path

            if (-not $SkipShoppingAgent) {
                $rolesDir = Join-Path $Ap2Root "code\samples\python\src\roles"
                $adk = Start-TrackedProcess -Name "ap2-hp-shopping-agent" -FilePath $AdkExe -ArgumentList @("web", "--host", "127.0.0.1", "--port", "8000", $rolesDir) -WorkingDirectory $Ap2Root -Port 8000 -LogBase "ap2-hp-adk"
                $startedEntries += $adk.Entry; Save-OwnedProcesses -Entries $startedEntries
                $null = Wait-ServiceReady -Name "ap2-hp-shopping-agent" -ProcessObj $adk.Process -Port 8000 -HealthUrl "http://127.0.0.1:8000/list-apps" -RequiredSubstring '"shopping_agent"' -TimeoutSeconds 45 -ErrLog $adk.Entry.err_log_path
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
