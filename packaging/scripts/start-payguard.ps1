# Start the packaged PAYGUARD Phase 2.1 Go gateway + persistent Rust worker.
param(
    [int]$Port = 0,
    [string]$ListenAddr = "",
    [switch]$AllowExternalBind,
    [switch]$Background,
    [switch]$RequireAp2
)

$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "lifecycle-common.ps1")

$ReleaseRoot = Split-Path -Parent $PSScriptRoot
$GatewayBin = Join-Path $ReleaseRoot "payguard-gateway.exe"
$WorkerBin = Join-Path $ReleaseRoot "payguard.exe"
$EnvFile = Join-Path $ReleaseRoot "config\.env"
$RunDir = Join-Path $ReleaseRoot "run"
$PidFile = Join-Path $RunDir "payguard-gateway.pid"

if (-not (Test-Path $GatewayBin)) {
    throw "Gateway binary not found: $GatewayBin"
}
if (-not (Test-Path $WorkerBin)) {
    throw "Rust worker binary not found: $WorkerBin"
}

# Load optional config\.env without overriding variables already set in the environment.
if (Test-Path $EnvFile) {
    foreach ($line in Get-Content $EnvFile) {
        $trimmed = $line.Trim()
        if ($trimmed -eq "" -or $trimmed.StartsWith("#")) { continue }
        $idx = $trimmed.IndexOf("=")
        if ($idx -lt 1) { continue }
        $key = $trimmed.Substring(0, $idx).Trim()
        $val = $trimmed.Substring($idx + 1).Trim()
        if ([string]::IsNullOrWhiteSpace((Get-Item "Env:$key" -ErrorAction SilentlyContinue).Value)) {
            if ($val -ne "") {
                Set-Item "Env:$key" $val
            }
        }
    }
}

if ($ListenAddr -ne "") {
    $env:PAYGUARD_LISTEN_ADDR = $ListenAddr
} elseif ($Port -gt 0) {
    $env:PAYGUARD_LISTEN_ADDR = "127.0.0.1:$Port"
} elseif ([string]::IsNullOrWhiteSpace($env:PAYGUARD_LISTEN_ADDR)) {
    $env:PAYGUARD_LISTEN_ADDR = "127.0.0.1:8080"
}

if ($AllowExternalBind) {
    $env:PAYGUARD_ALLOW_EXTERNAL_BIND = "true"
}

# Warn explicitly on non-loopback bind.
$listenInfo = Split-ListenAddress -ListenAddr $env:PAYGUARD_LISTEN_ADDR
$hostPart = $listenInfo.BareHost
if ($hostPart -notin @("127.0.0.1", "localhost", "::1")) {
    Write-Warning "PAYGUARD_LISTEN_ADDR='$($env:PAYGUARD_LISTEN_ADDR)' is NOT a loopback address. This prototype serves unencrypted HTTP."
    if ($env:PAYGUARD_ALLOW_EXTERNAL_BIND -notin @("true", "1", "yes", "on")) {
        throw "Refusing external bind. Use 127.0.0.1 or pass -AllowExternalBind explicitly."
    }
}

# Generate a fresh random admin token if none is supplied or left as the example placeholder.
if ([string]::IsNullOrWhiteSpace($env:PAYGUARD_ADMIN_TOKEN) -or $env:PAYGUARD_ADMIN_TOKEN -eq "REPLACE_WITH_STRONG_RANDOM_TOKEN") {
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $env:PAYGUARD_ADMIN_TOKEN = "pg_admin_" + [Convert]::ToBase64String($bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')
    Write-Host "Generated ephemeral session PAYGUARD_ADMIN_TOKEN (not printed or logged)." -ForegroundColor Yellow
}

$env:PAYGUARD_WORKER_BIN = $WorkerBin
$env:PAYGUARD_WORKSPACE_ROOT = $ReleaseRoot

# Check Python only when explicitly configured, venv already exists, or -RequireAp2 is passed.
$LocalVenvPy = Join-Path $ReleaseRoot "python\.venv\Scripts\python.exe"
if ([string]::IsNullOrWhiteSpace($env:PAYGUARD_PYTHON_BIN) -and (Test-Path $LocalVenvPy)) {
    $env:PAYGUARD_PYTHON_BIN = $LocalVenvPy
}

if (-not [string]::IsNullOrWhiteSpace($env:PAYGUARD_PYTHON_BIN)) {
    if (-not (Test-Path $env:PAYGUARD_PYTHON_BIN)) {
        throw "PAYGUARD_PYTHON_BIN does not exist: $($env:PAYGUARD_PYTHON_BIN)"
    }
    Write-Host "AP2 Python runtime configured: $($env:PAYGUARD_PYTHON_BIN)" -ForegroundColor Green
} elseif ($RequireAp2) {
    throw "AP2 required (-RequireAp2) but no Python runtime configured. Run .\python\setup-python.ps1 first."
} else {
    Write-Host "Python AP2 runtime not configured (non-AP2 transactions work; AP2 requests fail closed with BLOCK)." -ForegroundColor Yellow
}

$ApiUrl = $listenInfo.ProbeBaseUrl

# Pre-flight lifecycle checks (stale PID cleanup, duplicate prevention, degraded self-healing, orphan workers, port occupancy).
if (Test-Path $PidFile) {
    try {
        $pidRec = Read-GatewayPidRecord -PidFile $PidFile
        $pidInfo = Get-VerifiedProcessInfo -ProcessId $pidRec.Pid
        if ($null -eq $pidInfo -or -not (Test-VerifiedExecutable -ProcInfo $pidInfo -ExpectedBaseName "payguard-gateway" -ExpectedExePath $GatewayBin -ExpectedStartFileTime $pidRec.StartTimeUtcFileTime)) {
            Write-Warning "Cleaning stale PID file '$PidFile' (PID $($pidRec.Pid) is not running or does not match '$GatewayBin')."
            Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
        }
    } catch {
        Write-Warning "Cleaning corrupt PID file '$PidFile': $($_.Exception.Message)"
        Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
    }
}

$existingGateways = @(Find-VerifiedReleaseGateways -GatewayBin $GatewayBin)
foreach ($gw in $existingGateways) {
    $probeUrls = @(Get-ProcessListeningUrls -ProcessId $gw.Pid)
    if ($probeUrls.Count -eq 0) {
        $probeUrls = @($listenInfo.ProbeBaseUrl)
    }
    $isHealthy = $false
    $isDegraded = $false
    foreach ($u in $probeUrls) {
        $probe = Get-GatewayHealthProbe -BaseUrl $u -TimeoutSec 2
        if ($probe.IsHealthy) {
            $isHealthy = $true
            break
        }
        if ($probe.IsDegraded) {
            $isDegraded = $true
        }
    }
    $hasLiveChildWorker = $false
    foreach ($wProc in @(Get-Process -Name "payguard" -ErrorAction SilentlyContinue)) {
        $wInfo = Get-VerifiedProcessInfo -ProcessId $wProc.Id
        if ($null -ne $wInfo -and $wInfo.ParentProcessId -eq $gw.Pid -and (Test-VerifiedExecutable -ProcInfo $wInfo -ExpectedBaseName "payguard" -ExpectedExePath $WorkerBin)) {
            $hasLiveChildWorker = $true
            break
        }
    }
    if ($isHealthy) {
        throw "PAYGUARD gateway is already running and healthy (PID $($gw.Pid), path '$($gw.ExecutablePath)'). Stop it first with .\scripts\stop-payguard.ps1."
    }
    if ($isDegraded -or (-not $hasLiveChildWorker)) {
        Write-Warning "Stopping stale degraded PAYGUARD gateway PID $($gw.Pid) ('$($gw.ExecutablePath)') before startup..."
        [void](Stop-VerifiedGatewayProcess -ProcInfo $gw -ExpectedExePath $GatewayBin -TimeoutSeconds 8)
        if (Test-Path $PidFile) {
            Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
        }
    }
}

Stop-OrphanedPayguardWorkers -WorkerBin $WorkerBin | Out-Null

$conflictingPids = @(Get-ConflictingPortListeners -ListenAddr $env:PAYGUARD_LISTEN_ADDR)
foreach ($ownerPid in $conflictingPids) {
    $ownerInfo = Get-VerifiedProcessInfo -ProcessId $ownerPid
    if (-not (Test-VerifiedExecutable -ProcInfo $ownerInfo -ExpectedBaseName "payguard-gateway")) {
        $ownerName = if ($null -ne $ownerInfo) { $ownerInfo.Name } else { "unknown" }
        $ownerPath = if ($null -ne $ownerInfo) { $ownerInfo.ExecutablePath } else { "unknown" }
        throw "Port $($listenInfo.Port) ($($env:PAYGUARD_LISTEN_ADDR)) is occupied by non-PAYGUARD process PID $ownerPid (name='$ownerName', path='$ownerPath'). Refusing to terminate unrelated process."
    }
    $portProbe = Get-GatewayHealthProbe -BaseUrl $listenInfo.ProbeBaseUrl -TimeoutSec 2
    if ($portProbe.IsDegraded) {
        Write-Warning "Port $($listenInfo.Port) is occupied by degraded payguard-gateway.exe PID $ownerPid ('$($ownerInfo.ExecutablePath)') returning 503 WORKER_UNAVAILABLE; stopping it cleanly..."
        [void](Stop-VerifiedGatewayProcess -ProcInfo $ownerInfo -TimeoutSeconds 8)
    } else {
        throw "Port $($listenInfo.Port) ($($env:PAYGUARD_LISTEN_ADDR)) is already in use by active payguard-gateway.exe PID $ownerPid ('$($ownerInfo.ExecutablePath)'). Stop that instance first or pass a different -Port."
    }
}

Write-Host "Starting PAYGUARD gateway on $ApiUrl (PROTOTYPE: in-memory state, simulated provider only)" -ForegroundColor Cyan

if ($Background) {
    New-Item -ItemType Directory -Force -Path $RunDir | Out-Null
    $proc = Start-Process -FilePath $GatewayBin -WorkingDirectory $ReleaseRoot -PassThru -WindowStyle Hidden
    $spawnedInfo = Get-VerifiedProcessInfo -ProcessId $proc.Id
    if ($null -eq $spawnedInfo) {
        $spawnedInfo = [pscustomobject]@{
            Pid                  = [int]$proc.Id
            Name                 = "payguard-gateway"
            ExecutablePath       = $GatewayBin
            StartTimeUtcFileTime = [int64]0
        }
    }
    Write-GatewayPidRecord -PidFile $PidFile -ProcInfo $spawnedInfo -ListenAddr $env:PAYGUARD_LISTEN_ADDR

    $ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 200
        if ($proc.HasExited) {
            Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
            Stop-OrphanedPayguardWorkers -WorkerBin $WorkerBin | Out-Null
            throw "Gateway exited unexpectedly during startup (code $($proc.ExitCode))."
        }
        $probe = Get-GatewayHealthProbe -BaseUrl $listenInfo.ProbeBaseUrl -TimeoutSec 2
        if ($probe.IsHealthy -and $probe.WorkerPid -gt 0 -and ($probe.GatewayPid -eq 0 -or $probe.GatewayPid -eq $proc.Id)) {
            $ready = $true
            break
        }
    }
    if (-not $ready) {
        $stillInfo = Get-VerifiedProcessInfo -ProcessId $proc.Id
        if ($null -ne $stillInfo -and (Test-VerifiedExecutable -ProcInfo $stillInfo -ExpectedBaseName "payguard-gateway" -ExpectedExePath $GatewayBin -ExpectedStartFileTime $spawnedInfo.StartTimeUtcFileTime)) {
            try { [void](Stop-VerifiedGatewayProcess -ProcInfo $stillInfo -ExpectedExePath $GatewayBin -TimeoutSeconds 5) } catch { }
        }
        Stop-OrphanedPayguardWorkers -WorkerBin $WorkerBin | Out-Null
        Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
        throw "Gateway did not become healthy at $ApiUrl/healthz"
    }
    Write-Host "PAYGUARD running in background (gateway PID $($proc.Id)) at $ApiUrl" -ForegroundColor Green
    Write-Host "Stop cleanly with: .\scripts\stop-payguard.ps1"
} else {
    Write-Host "Press Ctrl+C to shut down gracefully (gateway drains HTTP and closes the Rust worker)."
    & $GatewayBin
}
