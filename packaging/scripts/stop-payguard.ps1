# Gracefully stop a background PAYGUARD gateway started with scripts/start-payguard.ps1 -Background.
#
# Signals the local logon-session-scoped Win32 event Local\PAYGUARD_SHUTDOWN_<PID> so the
# gateway drains in-flight HTTP requests, closes the Rust worker's stdin, and exits cleanly.
# Only if graceful shutdown does not complete within -TimeoutSeconds does this script escalate
# to Stop-Process -Force (where the Windows Job Object still terminates the Rust worker).
param(
    [int]$GatewayPid = 0,
    [int]$TimeoutSeconds = 8
)

$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "lifecycle-common.ps1")

$ReleaseRoot = Split-Path -Parent $PSScriptRoot
$GatewayBin = Join-Path $ReleaseRoot "payguard-gateway.exe"
$WorkerBin = Join-Path $ReleaseRoot "payguard.exe"
$PidFile = Join-Path $ReleaseRoot "run\payguard-gateway.pid"

if ($GatewayPid -gt 0) {
    $pidRec = $null
    if (Test-Path $PidFile) {
        try {
            $candidateRec = Read-GatewayPidRecord -PidFile $PidFile
            if ($candidateRec.Pid -eq $GatewayPid) {
                $pidRec = $candidateRec
            }
        } catch { }
    }

    $info = Get-VerifiedProcessInfo -ProcessId $GatewayPid
    if ($null -eq $info) {
        Write-Host "Gateway PID $GatewayPid is not running." -ForegroundColor Yellow
        if ($null -ne $pidRec) {
            Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
        }
        Stop-OrphanedPayguardWorkers -WorkerBin $WorkerBin | Out-Null
        exit 0
    }

    $expectedStart = [int64]0
    if ($null -ne $pidRec) {
        $expectedStart = $pidRec.StartTimeUtcFileTime
    }
    if (-not (Test-VerifiedExecutable -ProcInfo $info -ExpectedBaseName "payguard-gateway" -ExpectedStartFileTime $expectedStart)) {
        if ($null -ne $pidRec) {
            Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
        }
        throw "Refusing to stop PID ${GatewayPid}: executable identity verification failed (process='$($info.Name)', path='$($info.ExecutablePath)')."
    }

    $res = Stop-VerifiedGatewayProcess -ProcInfo $info -TimeoutSeconds $TimeoutSeconds
    if ($null -ne $pidRec) {
        Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
    }
    Stop-OrphanedPayguardWorkers -WorkerBin $WorkerBin | Out-Null
    if ($res.Graceful) {
        Write-Host "PAYGUARD gateway PID $GatewayPid shut down gracefully." -ForegroundColor Green
    } else {
        Write-Host "PAYGUARD gateway PID $GatewayPid terminated forcefully." -ForegroundColor Yellow
    }
    exit 0
}

$targets = New-Object System.Collections.Generic.List[object]
$seenPids = @{}

if (Test-Path $PidFile) {
    $rec = Read-GatewayPidRecord -PidFile $PidFile
    $info = Get-VerifiedProcessInfo -ProcessId $rec.Pid
    if ($null -eq $info) {
        Write-Host "Removing stale PID file (PID $($rec.Pid) is not running)." -ForegroundColor Yellow
        Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
    } elseif (-not (Test-VerifiedExecutable -ProcInfo $info -ExpectedBaseName "payguard-gateway" -ExpectedExePath $GatewayBin -ExpectedStartFileTime $rec.StartTimeUtcFileTime)) {
        Write-Warning "Stale PID $($rec.Pid) in PID file belongs to unrelated or reused process '$($info.Name)' ('$($info.ExecutablePath)'); removing stale PID file without touching PID $($rec.Pid)."
        Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
    } else {
        $targets.Add($info)
        $seenPids[[int]$info.Pid] = $true
    }
}

foreach ($gw in @(Find-VerifiedReleaseGateways -GatewayBin $GatewayBin)) {
    if (-not $seenPids.ContainsKey([int]$gw.Pid)) {
        $targets.Add($gw)
        $seenPids[[int]$gw.Pid] = $true
    }
}

if ($targets.Count -eq 0) {
    $orphans = @(Stop-OrphanedPayguardWorkers -WorkerBin $WorkerBin)
    if ($orphans.Count -gt 0) {
        Write-Host "Cleaned up $($orphans.Count) orphaned PAYGUARD Rust worker process(es): $($orphans -join ', ')." -ForegroundColor Yellow
    } else {
        Write-Host "No running PAYGUARD gateway found for $ReleaseRoot. Nothing to stop." -ForegroundColor Yellow
    }
    exit 0
}

foreach ($t in $targets) {
    $res = Stop-VerifiedGatewayProcess -ProcInfo $t -ExpectedExePath $GatewayBin -TimeoutSeconds $TimeoutSeconds
    if ($res.Graceful) {
        Write-Host "PAYGUARD gateway PID $($t.Pid) shut down gracefully." -ForegroundColor Green
    } else {
        Write-Host "PAYGUARD gateway PID $($t.Pid) terminated forcefully." -ForegroundColor Yellow
    }
}

Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
Stop-OrphanedPayguardWorkers -WorkerBin $WorkerBin | Out-Null
