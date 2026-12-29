# Shared Windows PowerShell 5.1 lifecycle helpers for start-payguard.ps1 and stop-payguard.ps1.
# Safety invariant: never terminate any process based solely on PID or occupied port.
# Always verify executable name, full canonical path (when expected), and start-time identity.

function Get-CanonicalPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) {
        return ""
    }
    return [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
}

function Split-ListenAddress {
    param([Parameter(Mandatory = $true)][string]$ListenAddr)
    $trimmed = $ListenAddr.Trim()
    $idx = $trimmed.LastIndexOf(':')
    if ($idx -lt 0 -or $idx -ge ($trimmed.Length - 1)) {
        throw "Invalid listen address '$ListenAddr': expected host:port."
    }
    $rawHost = $trimmed.Substring(0, $idx)
    $portStr = $trimmed.Substring($idx + 1)
    $port = 0
    if (-not [int]::TryParse($portStr, [ref]$port) -or $port -le 0 -or $port -gt 65535) {
        throw "Invalid port in listen address '$ListenAddr'."
    }
    $bareHost = $rawHost.Trim('[', ']')
    $probeHost = $bareHost
    if ($bareHost -eq "" -or $bareHost -eq "0.0.0.0") {
        $probeHost = "127.0.0.1"
    } elseif ($bareHost -eq "::") {
        $probeHost = "[::1]"
    } elseif ($bareHost.Contains(":")) {
        $probeHost = "[$bareHost]"
    }
    return [pscustomobject]@{
        RawHost      = $rawHost
        BareHost     = $bareHost
        Port         = [int]$port
        ProbeHost    = $probeHost
        ProbeBaseUrl = "http://${probeHost}:${port}"
    }
}

function Get-VerifiedProcessInfo {
    param([int]$ProcessId)
    if ($ProcessId -le 0) {
        return $null
    }
    $proc = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if ($null -eq $proc) {
        return $null
    }
    $cim = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $ProcessId" -ErrorAction SilentlyContinue

    $exePath = ""
    try {
        if (-not [string]::IsNullOrWhiteSpace($proc.Path)) {
            $exePath = $proc.Path
        }
    } catch { }
    if ([string]::IsNullOrWhiteSpace($exePath) -and $null -ne $cim -and -not [string]::IsNullOrWhiteSpace($cim.ExecutablePath)) {
        $exePath = $cim.ExecutablePath
    }

    $startFileTime = [int64]0
    try {
        $startFileTime = [int64]$proc.StartTime.ToUniversalTime().ToFileTimeUtc()
    } catch { }
    if ($startFileTime -le 0 -and $null -ne $cim -and $null -ne $cim.CreationDate) {
        try {
            $startFileTime = [int64]$cim.CreationDate.ToUniversalTime().ToFileTimeUtc()
        } catch { }
    }

    $cmdLine = ""
    $parentPid = 0
    if ($null -ne $cim) {
        if ($null -ne $cim.CommandLine) { $cmdLine = [string]$cim.CommandLine }
        if ($null -ne $cim.ParentProcessId) { $parentPid = [int]$cim.ParentProcessId }
    }

    return [pscustomobject]@{
        Pid                  = [int]$ProcessId
        Name                 = [string]$proc.Name
        ExecutablePath       = [string]$exePath
        CommandLine          = $cmdLine
        ParentProcessId      = $parentPid
        StartTimeUtcFileTime = $startFileTime
    }
}

function Test-StartTimeMatches {
    param(
        [int64]$ExpectedFileTime,
        [int64]$ActualFileTime
    )
    if ($ExpectedFileTime -le 0) {
        return $true
    }
    if ($ActualFileTime -le 0) {
        return $false
    }
    # Allow 1-second tolerance (10,000,000 100-ns ticks) for Process.StartTime vs WMI rounding.
    return ([Math]::Abs($ActualFileTime - $ExpectedFileTime) -le 10000000)
}

function Test-VerifiedExecutable {
    param(
        $ProcInfo,
        [Parameter(Mandatory = $true)][string]$ExpectedBaseName,
        [string]$ExpectedExePath = "",
        [int64]$ExpectedStartFileTime = 0
    )
    if ($null -eq $ProcInfo -or [string]::IsNullOrWhiteSpace($ProcInfo.ExecutablePath)) {
        return $false
    }
    if (-not [string]::Equals($ProcInfo.Name, $ExpectedBaseName, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }
    $actualFileName = [System.IO.Path]::GetFileName($ProcInfo.ExecutablePath)
    if (-not [string]::Equals($actualFileName, "$ExpectedBaseName.exe", [System.StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }
    if (-not (Test-Path -LiteralPath $ProcInfo.ExecutablePath)) {
        return $false
    }
    if ($ExpectedExePath -ne "") {
        $actualCanon = Get-CanonicalPath -Path $ProcInfo.ExecutablePath
        $expectedCanon = Get-CanonicalPath -Path $ExpectedExePath
        if (-not [string]::Equals($actualCanon, $expectedCanon, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $false
        }
    }
    if (-not (Test-StartTimeMatches -ExpectedFileTime $ExpectedStartFileTime -ActualFileTime $ProcInfo.StartTimeUtcFileTime)) {
        return $false
    }
    return $true
}

function Write-GatewayPidRecord {
    param(
        [Parameter(Mandatory = $true)][string]$PidFile,
        [Parameter(Mandatory = $true)]$ProcInfo,
        [string]$ListenAddr = ""
    )
    $parentDir = Split-Path -Parent $PidFile
    if (-not [string]::IsNullOrWhiteSpace($parentDir)) {
        New-Item -ItemType Directory -Force -Path $parentDir | Out-Null
    }
    $record = [ordered]@{
        pid                     = [int]$ProcInfo.Pid
        executable_path         = (Get-CanonicalPath -Path $ProcInfo.ExecutablePath)
        start_time_utc_filetime = [int64]$ProcInfo.StartTimeUtcFileTime
        listen_addr             = $ListenAddr
        recorded_at_utc         = (Get-Date).ToUniversalTime().ToString("o")
    }
    ($record | ConvertTo-Json -Compress) | Set-Content -Path $PidFile -NoNewline -Encoding UTF8
}

function Read-GatewayPidRecord {
    param([Parameter(Mandatory = $true)][string]$PidFile)
    $raw = (Get-Content -Path $PidFile -Raw).Trim()
    $legacyPid = 0
    if ([int]::TryParse($raw, [ref]$legacyPid) -and $legacyPid -gt 0) {
        return [pscustomobject]@{
            Pid                  = [int]$legacyPid
            ExecutablePath       = ""
            StartTimeUtcFileTime = [int64]0
            ListenAddr           = ""
        }
    }
    $parsed = $null
    try {
        $parsed = $raw | ConvertFrom-Json
    } catch {
        throw "Invalid PID state in ${PidFile}: '$raw'"
    }
    $pidVal = 0
    if ($null -eq $parsed -or $null -eq $parsed.pid -or -not [int]::TryParse([string]$parsed.pid, [ref]$pidVal) -or $pidVal -le 0) {
        throw "Invalid PID state in ${PidFile}: '$raw'"
    }
    $exeVal = ""
    if ($null -ne $parsed.PSObject.Properties["executable_path"] -and $null -ne $parsed.executable_path) {
        $exeVal = [string]$parsed.executable_path
    }
    $startVal = [int64]0
    if ($null -ne $parsed.PSObject.Properties["start_time_utc_filetime"] -and $null -ne $parsed.start_time_utc_filetime) {
        [void][int64]::TryParse([string]$parsed.start_time_utc_filetime, [ref]$startVal)
    }
    $listenVal = ""
    if ($null -ne $parsed.PSObject.Properties["listen_addr"] -and $null -ne $parsed.listen_addr) {
        $listenVal = [string]$parsed.listen_addr
    }
    return [pscustomobject]@{
        Pid                  = [int]$pidVal
        ExecutablePath       = $exeVal
        StartTimeUtcFileTime = $startVal
        ListenAddr           = $listenVal
    }
}

function Get-GatewayHealthProbe {
    param(
        [Parameter(Mandatory = $true)][string]$BaseUrl,
        [int]$TimeoutSec = 2
    )
    $status = 0
    $rawBody = ""
    $reachable = $false
    try {
        $resp = Invoke-WebRequest -Uri "$BaseUrl/healthz" -UseBasicParsing -TimeoutSec $TimeoutSec
        $reachable = $true
        $status = [int]$resp.StatusCode
        $rawBody = [string]$resp.Content
    } catch {
        $webResp = $_.Exception.Response
        if ($null -ne $webResp) {
            $reachable = $true
            $status = [int]$webResp.StatusCode
            if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
                $rawBody = [string]$_.ErrorDetails.Message
            } else {
                try {
                    $stream = $webResp.GetResponseStream()
                    if ($null -ne $stream) {
                        $reader = New-Object System.IO.StreamReader($stream)
                        $rawBody = $reader.ReadToEnd()
                        $reader.Close()
                    }
                } catch { }
            }
        }
    }

    $parsed = $null
    if (-not [string]::IsNullOrWhiteSpace($rawBody)) {
        try { $parsed = $rawBody | ConvertFrom-Json } catch { $parsed = $null }
    }

    $gwStatus = ""
    $wrkStatus = ""
    $errCode = ""
    $gwPid = 0
    $wrkPid = 0
    if ($null -ne $parsed) {
        if ($null -ne $parsed.PSObject.Properties["gateway_status"] -and $null -ne $parsed.gateway_status) {
            $gwStatus = [string]$parsed.gateway_status
        }
        if ($null -ne $parsed.PSObject.Properties["worker_status"] -and $null -ne $parsed.worker_status) {
            $wrkStatus = [string]$parsed.worker_status
        }
        if ($null -ne $parsed.PSObject.Properties["error_code"] -and $null -ne $parsed.error_code) {
            $errCode = [string]$parsed.error_code
        }
        if ($null -ne $parsed.PSObject.Properties["gateway_pid"] -and $null -ne $parsed.gateway_pid) {
            [void][int]::TryParse([string]$parsed.gateway_pid, [ref]$gwPid)
        }
        if ($null -ne $parsed.PSObject.Properties["worker"] -and $null -ne $parsed.worker) {
            if ($null -ne $parsed.worker.PSObject.Properties["pid"] -and $null -ne $parsed.worker.pid) {
                [void][int]::TryParse([string]$parsed.worker.pid, [ref]$wrkPid)
            }
        }
    }

    $isPayguard = ($gwStatus -in @("ok", "degraded"))
    $isHealthy = ($status -eq 200 -and $gwStatus -eq "ok" -and $wrkStatus -eq "ok")
    $isDegraded = ($status -eq 503 -and ($errCode -eq "WORKER_UNAVAILABLE" -or $wrkStatus -eq "unavailable"))

    return [pscustomobject]@{
        Reachable  = $reachable
        StatusCode = $status
        Body       = $parsed
        IsPayguard = $isPayguard
        IsHealthy  = $isHealthy
        IsDegraded = $isDegraded
        GatewayPid = $gwPid
        WorkerPid  = $wrkPid
    }
}

function Test-BindHostConflict {
    param(
        [string]$TargetHost,
        [string]$ExistingHost
    )
    $t = $TargetHost.Trim('[', ']').ToLowerInvariant()
    $e = $ExistingHost.Trim('[', ']').ToLowerInvariant()
    $wildcards = @("", "0.0.0.0", "::")
    if ($t -in $wildcards -or $e -in $wildcards) {
        return $true
    }
    if ($t -eq $e) {
        return $true
    }
    if ($t -eq "localhost" -and $e -in @("127.0.0.1", "::1")) {
        return $true
    }
    if ($e -eq "localhost" -and $t -in @("127.0.0.1", "::1")) {
        return $true
    }
    return $false
}

function Get-ConflictingPortListeners {
    param([Parameter(Mandatory = $true)][string]$ListenAddr)
    $parsed = Split-ListenAddress -ListenAddr $ListenAddr
    $conns = @(Get-NetTCPConnection -LocalPort $parsed.Port -State Listen -ErrorAction SilentlyContinue)
    $pids = New-Object System.Collections.Generic.List[int]
    foreach ($c in $conns) {
        $owning = [int]$c.OwningProcess
        if ($owning -le 0) { continue }
        if (Test-BindHostConflict -TargetHost $parsed.BareHost -ExistingHost ([string]$c.LocalAddress)) {
            if (-not $pids.Contains($owning)) {
                $pids.Add($owning)
            }
        }
    }
    return @($pids.ToArray())
}

function Find-VerifiedReleaseGateways {
    param([Parameter(Mandatory = $true)][string]$GatewayBin)
    $results = New-Object System.Collections.Generic.List[object]
    $procs = @(Get-Process -Name "payguard-gateway" -ErrorAction SilentlyContinue)
    foreach ($p in $procs) {
        $info = Get-VerifiedProcessInfo -ProcessId $p.Id
        if (Test-VerifiedExecutable -ProcInfo $info -ExpectedBaseName "payguard-gateway" -ExpectedExePath $GatewayBin) {
            $results.Add($info)
        }
    }
    return @($results.ToArray())
}

function Get-ProcessListeningUrls {
    param([Parameter(Mandatory = $true)][int]$ProcessId)
    $urls = New-Object System.Collections.Generic.List[string]
    $conns = @(Get-NetTCPConnection -OwningProcess $ProcessId -State Listen -ErrorAction SilentlyContinue)
    foreach ($c in $conns) {
        try {
            $addr = Split-ListenAddress -ListenAddr "$($c.LocalAddress):$($c.LocalPort)"
            if (-not $urls.Contains($addr.ProbeBaseUrl)) {
                $urls.Add($addr.ProbeBaseUrl)
            }
        } catch { }
    }
    return @($urls.ToArray())
}

function Stop-VerifiedGatewayProcess {
    param(
        [Parameter(Mandatory = $true)]$ProcInfo,
        [string]$ExpectedExePath = "",
        [int]$TimeoutSeconds = 8
    )
    if (-not (Test-VerifiedExecutable -ProcInfo $ProcInfo -ExpectedBaseName "payguard-gateway" -ExpectedExePath $ExpectedExePath -ExpectedStartFileTime $ProcInfo.StartTimeUtcFileTime)) {
        throw "Refusing to stop PID $($ProcInfo.Pid): executable identity verification failed (name='$($ProcInfo.Name)', path='$($ProcInfo.ExecutablePath)')."
    }

    $eventName = "Local\PAYGUARD_SHUTDOWN_$($ProcInfo.Pid)"
    $signaledGraceful = $false
    try {
        $evt = [System.Threading.EventWaitHandle]::OpenExisting($eventName)
        try {
            Write-Host "Requesting graceful shutdown of PAYGUARD gateway PID $($ProcInfo.Pid) via $eventName..." -ForegroundColor Cyan
            [void]$evt.Set()
            $signaledGraceful = $true
        } finally {
            $evt.Dispose()
        }
    } catch {
        Write-Warning "Could not open graceful shutdown event '$eventName': $($_.Exception.Message)"
    }

    $exited = $false
    $gracefulExit = $false
    if ($signaledGraceful) {
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while ((Get-Date) -lt $deadline) {
            $current = Get-VerifiedProcessInfo -ProcessId $ProcInfo.Pid
            if ($null -eq $current -or -not (Test-StartTimeMatches -ExpectedFileTime $ProcInfo.StartTimeUtcFileTime -ActualFileTime $current.StartTimeUtcFileTime)) {
                $exited = $true
                $gracefulExit = $true
                break
            }
            Start-Sleep -Milliseconds 100
        }
    }

    if (-not $exited) {
        $stillRunning = Get-VerifiedProcessInfo -ProcessId $ProcInfo.Pid
        if ($null -eq $stillRunning -or -not (Test-StartTimeMatches -ExpectedFileTime $ProcInfo.StartTimeUtcFileTime -ActualFileTime $stillRunning.StartTimeUtcFileTime)) {
            $exited = $true
        } elseif (Test-VerifiedExecutable -ProcInfo $stillRunning -ExpectedBaseName "payguard-gateway" -ExpectedExePath $ExpectedExePath -ExpectedStartFileTime $ProcInfo.StartTimeUtcFileTime) {
            Write-Warning "Graceful shutdown timed out or event unavailable; escalating to Stop-Process -Force on verified gateway PID $($ProcInfo.Pid) (Job Object terminates Rust worker)."
            Stop-Process -Id $ProcInfo.Pid -Force -ErrorAction SilentlyContinue
            $forceDeadline = (Get-Date).AddSeconds(5)
            while ((Get-Date) -lt $forceDeadline) {
                $check = Get-VerifiedProcessInfo -ProcessId $ProcInfo.Pid
                if ($null -eq $check -or -not (Test-StartTimeMatches -ExpectedFileTime $ProcInfo.StartTimeUtcFileTime -ActualFileTime $check.StartTimeUtcFileTime)) {
                    $exited = $true
                    break
                }
                Start-Sleep -Milliseconds 100
            }
        } else {
            throw "Refusing to force-stop PID $($ProcInfo.Pid): process identity changed during shutdown."
        }
    }

    if (-not $exited) {
        throw "Gateway PID $($ProcInfo.Pid) did not exit."
    }

    return [pscustomobject]@{
        Pid      = [int]$ProcInfo.Pid
        Graceful = [bool]$gracefulExit
    }
}

function Stop-OrphanedPayguardWorkers {
    param([Parameter(Mandatory = $true)][string]$WorkerBin)
    $cleaned = New-Object System.Collections.Generic.List[int]
    $procs = @(Get-Process -Name "payguard" -ErrorAction SilentlyContinue)
    foreach ($p in $procs) {
        $info = Get-VerifiedProcessInfo -ProcessId $p.Id
        if (-not (Test-VerifiedExecutable -ProcInfo $info -ExpectedBaseName "payguard" -ExpectedExePath $WorkerBin)) {
            continue
        }
        # Match only the 'worker' subcommand; never touch one-shot CLI invocations (e.g., evaluate/test).
        if ($info.CommandLine -notmatch '(?i)^(?:"[^"]+"|\S+)\s+worker(?:\s|$)') {
            continue
        }
        $parentInfo = Get-VerifiedProcessInfo -ProcessId $info.ParentProcessId
        if ($null -ne $parentInfo -and (Test-VerifiedExecutable -ProcInfo $parentInfo -ExpectedBaseName "payguard-gateway")) {
            continue
        }
        # Re-verify executable and start-time identity immediately before termination.
        $recheck = Get-VerifiedProcessInfo -ProcessId $info.Pid
        if ($null -eq $recheck) { continue }
        if (-not (Test-VerifiedExecutable -ProcInfo $recheck -ExpectedBaseName "payguard" -ExpectedExePath $WorkerBin -ExpectedStartFileTime $info.StartTimeUtcFileTime)) {
            continue
        }
        Write-Warning "Stopping orphaned PAYGUARD Rust worker PID $($recheck.Pid) ('$($recheck.ExecutablePath)', parent PID $($recheck.ParentProcessId) gone or not payguard-gateway)."
        Stop-Process -Id $recheck.Pid -Force -ErrorAction SilentlyContinue
        $deadline = (Get-Date).AddSeconds(3)
        while ((Get-Date) -lt $deadline) {
            $after = Get-VerifiedProcessInfo -ProcessId $recheck.Pid
            if ($null -eq $after -or -not (Test-StartTimeMatches -ExpectedFileTime $recheck.StartTimeUtcFileTime -ActualFileTime $after.StartTimeUtcFileTime)) {
                break
            }
            Start-Sleep -Milliseconds 100
        }
        $cleaned.Add([int]$recheck.Pid)
    }
    return @($cleaned.ToArray())
}
