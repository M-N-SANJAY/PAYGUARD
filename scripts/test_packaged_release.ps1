# End-to-end verification against the ACTUAL packaged release in dist/PAYGUARD/.
# Tests:
#   Suite A: Non-AP2 ALLOW + dispatch without Python; AP2 BLOCK without Python; graceful background stop.
#   Suite B: Standalone temp copy of dist/PAYGUARD with packaged python/setup-python.ps1 installed:
#            1. Valid AP2 bundle with registered merchant trust anchor -> ALLOW (ap2_verified=true)
#            2. Substituted merchant public key in incoming bundle     -> BLOCK
#            3. Merchant key missing from trusted registry (Flipkart)   -> BLOCK
#   Suite C: Direct foreground start + graceful local shutdown event verifying ExitCode 0 and worker EOF exit.
$ErrorActionPreference = "Stop"

$env:PATH = "$env:USERPROFILE\.cargo\bin;C:\Program Files\Go\bin;C:\Python313;C:\Python313\Scripts;$env:APPDATA\Python\Python313\Scripts;$env:PATH"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$DistPkg = Join-Path $RepoRoot "dist\PAYGUARD"
if (-not (Test-Path (Join-Path $DistPkg "payguard-gateway.exe"))) {
    throw "Packaged release not found at $DistPkg. Run scripts/package_release.ps1 first."
}

function Invoke-Api {
    param([string]$BaseUrl, [string]$Method, [string]$Path, [string]$Bearer = "", [object]$Body = $null)
    $headers = @{}
    if ($Bearer -ne "") { $headers["Authorization"] = "Bearer $Bearer" }
    $params = @{ Method = $Method; Uri = "$BaseUrl$Path"; Headers = $headers; ContentType = "application/json"; TimeoutSec = 30 }
    if ($null -ne $Body) { $params["Body"] = ($Body | ConvertTo-Json -Depth 15 -Compress) }
    try {
        $resp = Invoke-WebRequest @params -UseBasicParsing
        return [pscustomobject]@{ Status = [int]$resp.StatusCode; Body = ($resp.Content | ConvertFrom-Json) }
    } catch {
        $raw = if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { "" }
        $parsed = $null; try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $raw }
        return [pscustomobject]@{ Status = [int]$_.Exception.Response.StatusCode; Body = $parsed }
    }
}

function Assert-NoStrayProcesses {
    $stray = Get-Process -Name payguard,payguard-gateway -ErrorAction SilentlyContinue
    if ($stray) {
        $list = ($stray | ForEach-Object { "$($_.Name):$($_.Id)" }) -join ", "
        throw "Stray processes detected: $list"
    }
}

# ── Suite A: Non-AP2 without Python + AP2 fail-closed without Python + graceful background stop ──
Write-Host "`n=== Suite A: Packaged Non-AP2 & Missing Python ===" -ForegroundColor Cyan
$PortA = 18086
$UrlA = "http://127.0.0.1:$PortA"
$AdminA = "pkg-test-admin-suite-a"
$env:PAYGUARD_ADMIN_TOKEN = $AdminA
Remove-Item Env:PAYGUARD_PYTHON_BIN -ErrorAction SilentlyContinue

powershell -ExecutionPolicy Bypass -File (Join-Path $DistPkg "scripts\start-payguard.ps1") -Background -Port $PortA
if ($LASTEXITCODE -ne 0) { throw "Suite A start failed" }

try {
    $reg = Invoke-Api -BaseUrl $UrlA -Method "POST" -Path "/v1/agents/register" -Bearer $AdminA -Body @{
        agent_id = "AGENT_001"; display_name = "Pkg Test Agent"; requested_capabilities = @("payments:create")
    }
    if ($reg.Status -ne 201) { throw "Suite A register failed: HTTP $($reg.Status)" }
    $tok = $reg.Body.agent_credential

    $grt = Invoke-Api -BaseUrl $UrlA -Method "POST" -Path "/v1/agents/AGENT_001/capabilities/grant" -Bearer $AdminA -Body @{
        mission_id = "MISSION_001"; scope = "payments:create"; expires_in_seconds = 3600
    }
    if ($grt.Status -ne 201) { throw "Suite A grant failed: HTTP $($grt.Status)" }

    $nonAp2 = Invoke-Api -BaseUrl $UrlA -Method "POST" -Path "/v1/payments/authorize" -Bearer $tok -Body @{
        tx_id = "TX_PKGA_1"; idempotency_key = "ID_PKGA_1"; claimed_agent_id = "AGENT_001"
        mission_id = "MISSION_001"; expected_mission_version = 1
        merchant_id = "MERCHANT_AMAZON_IN"; checkout_domain = "https://amazon.in"; payee_id = "PAYEE_AMAZON_IN_001"
        currency = "INR"; expected_total_paise = 50000
        line_items = @(@{ item_id = "TKT-1"; title = "Concert Ticket"; quantity = 1; unit_price_paise = 50000 })
        price_breakdown = @{ items_subtotal_paise = 50000; tax_paise = 0; shipping_paise = 0; fees = @(); discount_paise = 0; final_payable_paise = 50000 }
        checkout_hash = "chk_pkga_1"
    }
    if ($nonAp2.Body.decision -ne "ALLOW" -or -not $nonAp2.Body.permit_issued) {
        throw "Suite A non-AP2 expected ALLOW, got: $($nonAp2.Body | ConvertTo-Json -Compress)"
    }
    $disp = Invoke-Api -BaseUrl $UrlA -Method "POST" -Path "/v1/payments/TX_PKGA_1/dispatch" -Bearer $tok -Body @{}
    if ($disp.Body.outcome -ne "PROVIDER_AUTHORIZED" -or $disp.Body.provider_calls_received -ne 1) {
        throw "Suite A dispatch failed: $($disp.Body | ConvertTo-Json -Compress)"
    }
    Write-Host "PASS: Non-AP2 ALLOW + PROVIDER_AUTHORIZED without Python" -ForegroundColor Green

    $ap2Bundle = Get-Content (Join-Path $RepoRoot "fixtures\ap2\valid_autonomous_bundle.json") -Raw | ConvertFrom-Json
    $ap2NoPy = Invoke-Api -BaseUrl $UrlA -Method "POST" -Path "/v1/payments/authorize" -Bearer $tok -Body @{
        tx_id = "TX_PKGA_AP2"; idempotency_key = "ID_PKGA_AP2"; claimed_agent_id = "AGENT_001"
        mission_id = "MISSION_001"; expected_mission_version = 1
        merchant_id = "MERCHANT_AMAZON_IN"; checkout_domain = "https://amazon.in"; payee_id = "PAYEE_AMAZON_IN_001"
        currency = "INR"; expected_total_paise = 50000
        line_items = @(@{ item_id = "TKT-1"; title = "Concert Ticket"; quantity = 1; unit_price_paise = 50000 })
        price_breakdown = @{ items_subtotal_paise = 50000; tax_paise = 0; shipping_paise = 0; fees = @(); discount_paise = 0; final_payable_paise = 50000 }
        checkout_hash = "chk_pkga_ap2"; ap2_bundle = $ap2Bundle
    }
    if ($ap2NoPy.Body.decision -ne "BLOCK" -or $ap2NoPy.Body.permit_issued -or ($ap2NoPy.Body.reason_codes -notcontains "AP2_VERIFICATION_FAILED")) {
        throw "Suite A AP2-without-Python expected BLOCK(AP2_VERIFICATION_FAILED), got: $($ap2NoPy.Body | ConvertTo-Json -Compress)"
    }
    Write-Host "PASS: AP2 without Python failed closed (BLOCK, AP2_VERIFICATION_FAILED)" -ForegroundColor Green
} finally {
    $stopOut = powershell -ExecutionPolicy Bypass -File (Join-Path $DistPkg "scripts\stop-payguard.ps1") 2>&1 | Out-String
    Write-Host $stopOut.Trim()
    Remove-Item Env:PAYGUARD_ADMIN_TOKEN -ErrorAction SilentlyContinue
    if ($stopOut -notmatch "shut down gracefully") {
        throw "Suite A expected graceful background shutdown, got: $stopOut"
    }
}
Assert-NoStrayProcesses
Write-Host "PASS: Suite A graceful background shutdown verified (zero stray processes)" -ForegroundColor Green

# ── Suite B: Standalone copy of dist/PAYGUARD with packaged Python AP2 runtime ──
Write-Host "`n=== Suite B: Packaged AP2 Valid / Substituted Key / Missing Trust Anchor ===" -ForegroundColor Cyan
$TempPkg = Join-Path $env:TEMP ("payguard-pkg-ap2-test-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
Copy-Item -Recurse -Path $DistPkg -Destination $TempPkg
$PortB = 18087
$UrlB = "http://127.0.0.1:$PortB"
$AdminB = "pkg-test-admin-suite-b"

try {
    powershell -ExecutionPolicy Bypass -File (Join-Path $TempPkg "python\setup-python.ps1")
    if ($LASTEXITCODE -ne 0) { throw "Packaged setup-python.ps1 failed" }

    $PyExe = Join-Path $TempPkg "python\.venv\Scripts\python.exe"
    $env:PYTHONUTF8 = "1"
    $env:PYTHONIOENCODING = "utf-8"

    $genScript = @'
import json, time
from ap2.sdk.utils import compute_sha256_b64url
from ap2.sdk.generated.types.merchant import Merchant
from payguard_ap2.fixtures import (
    build_autonomous_ap2_bundle,
    default_concert_ticket_line_item,
    default_synthetic_keys,
    derive_synthetic_ec_jwk,
)

def public_jwk_dict(jwk):
    return json.loads(jwk.export_public())

now = int(time.time())
keys = default_synthetic_keys()
attacker_key = derive_synthetic_ec_jwk("attacker-merchant", "attacker-key-1")
flipkart_key = derive_synthetic_ec_jwk("merchant-flipkart", "merchant-flipkart-1")

def pack(tx_id, merchant_id, payee_id, domain, m_key, req_m_jwk):
    b = build_autonomous_ap2_bundle(
        request_id=f"pkg-{tx_id}",
        tx_id=tx_id,
        checkout_id=f"chk_{tx_id}",
        merchant=Merchant(id=merchant_id, name=merchant_id, website=domain),
        payee=Merchant(id=payee_id, name=merchant_id, website=domain),
        merchant_key=m_key,
        line_items=[default_concert_ticket_line_item(quantity=1, unit_price_minor=50_000)],
        issued_at_unix_ts=now - 30,
        expires_at_unix_ts=now + 600,
        evaluation_unix_ts=now,
    )
    d = json.loads(b.model_dump_json())
    d["trusted_keys"]["merchant_public_jwk"] = req_m_jwk
    return {
        "bundle": d,
        "checkout_hash": compute_sha256_b64url(b.artifacts.checkout_jwt),
    }

out = {
    "agent_pub_jwk": public_jwk_dict(keys["agent_001"]),
    "valid": pack(
        "TX_PKGB_VALID",
        "MERCHANT_AMAZON_IN",
        "PAYEE_AMAZON_IN_001",
        "https://amazon.in",
        keys["merchant_amazon_in"],
        public_jwk_dict(keys["merchant_amazon_in"]),
    ),
    "substituted": pack(
        "TX_PKGB_SUB",
        "MERCHANT_AMAZON_IN",
        "PAYEE_AMAZON_IN_001",
        "https://amazon.in",
        attacker_key,
        public_jwk_dict(attacker_key),
    ),
    "missing_anchor": pack(
        "TX_PKGB_FLIPKART",
        "MERCHANT_FLIPKART",
        "PAYEE_FLIPKART_001",
        "https://flipkart.com",
        flipkart_key,
        public_jwk_dict(flipkart_key),
    ),
}
print(json.dumps(out))
'@
    $genRaw = $genScript | & $PyExe -
    if ($LASTEXITCODE -ne 0) { throw "Failed to mint packaged AP2 test bundles" }
    $bundles = $genRaw | ConvertFrom-Json

    $env:PAYGUARD_ADMIN_TOKEN = $AdminB
    Remove-Item Env:PAYGUARD_PYTHON_BIN -ErrorAction SilentlyContinue
    powershell -ExecutionPolicy Bypass -File (Join-Path $TempPkg "scripts\start-payguard.ps1") -Background -Port $PortB -RequireAp2
    if ($LASTEXITCODE -ne 0) { throw "Suite B start failed" }

    try {
        # Register AGENT_001 WITH its synthetic public JWK (trusted merchant key loads from config/trusted_merchants.json!)
        $reg = Invoke-Api -BaseUrl $UrlB -Method "POST" -Path "/v1/agents/register" -Bearer $AdminB -Body @{
            agent_id = "AGENT_001"
            display_name = "Pkg AP2 Agent"
            requested_capabilities = @("payments:create")
            ap2_public_jwk = $bundles.agent_pub_jwk
        }
        if ($reg.Status -ne 201) { throw "Suite B register failed: HTTP $($reg.Status)" }
        $tok = $reg.Body.agent_credential

        $grt = Invoke-Api -BaseUrl $UrlB -Method "POST" -Path "/v1/agents/AGENT_001/capabilities/grant" -Bearer $AdminB -Body @{
            mission_id = "MISSION_001"; scope = "payments:create"; expires_in_seconds = 3600
        }
        if ($grt.Status -ne 201) { throw "Suite B grant failed: HTTP $($grt.Status)" }

        # Case 1: Valid AP2 bundle with registered merchant trust anchor -> ALLOW
        $r1 = Invoke-Api -BaseUrl $UrlB -Method "POST" -Path "/v1/payments/authorize" -Bearer $tok -Body @{
            tx_id = "TX_PKGB_VALID"; idempotency_key = "ID_PKGB_VALID"; claimed_agent_id = "AGENT_001"
            mission_id = "MISSION_001"; expected_mission_version = 1
            merchant_id = "MERCHANT_AMAZON_IN"; checkout_domain = "https://amazon.in"; payee_id = "PAYEE_AMAZON_IN_001"
            currency = "INR"; expected_total_paise = 50000
            line_items = @(@{ item_id = "TKT-CONCERT-STD"; title = "Concert Ticket Standard"; quantity = 1; unit_price_paise = 50000 })
            price_breakdown = @{ items_subtotal_paise = 50000; tax_paise = 0; shipping_paise = 0; fees = @(); discount_paise = 0; final_payable_paise = 50000 }
            checkout_hash = $bundles.valid.checkout_hash; ap2_bundle = $bundles.valid.bundle
        }
        if ($r1.Body.decision -ne "ALLOW" -or $r1.Body.ap2_verified -ne $true -or -not $r1.Body.permit_issued) {
            throw "Suite B Case 1 (valid) expected ALLOW(ap2_verified=true), got: $($r1.Body | ConvertTo-Json -Compress)"
        }
        Write-Host "PASS: Suite B Case 1 — Valid AP2 with packaged merchant trust anchor -> ALLOW (ap2_verified=true)" -ForegroundColor Green

        # Case 2: Substituted merchant public key -> BLOCK (AGENT_CLAIM_MISMATCH_WITH_VERIFIED_EVIDENCE)
        $r2 = Invoke-Api -BaseUrl $UrlB -Method "POST" -Path "/v1/payments/authorize" -Bearer $tok -Body @{
            tx_id = "TX_PKGB_SUB"; idempotency_key = "ID_PKGB_SUB"; claimed_agent_id = "AGENT_001"
            mission_id = "MISSION_001"; expected_mission_version = 1
            merchant_id = "MERCHANT_AMAZON_IN"; checkout_domain = "https://amazon.in"; payee_id = "PAYEE_AMAZON_IN_001"
            currency = "INR"; expected_total_paise = 50000
            line_items = @(@{ item_id = "TKT-CONCERT-STD"; title = "Concert Ticket Standard"; quantity = 1; unit_price_paise = 50000 })
            price_breakdown = @{ items_subtotal_paise = 50000; tax_paise = 0; shipping_paise = 0; fees = @(); discount_paise = 0; final_payable_paise = 50000 }
            checkout_hash = $bundles.substituted.checkout_hash; ap2_bundle = $bundles.substituted.bundle
        }
        if ($r2.Body.decision -ne "BLOCK" -or $r2.Body.permit_issued -or ($r2.Body.reason_codes -notcontains "AGENT_CLAIM_MISMATCH_WITH_VERIFIED_EVIDENCE")) {
            throw "Suite B Case 2 (substituted key) expected BLOCK(AGENT_CLAIM_MISMATCH_WITH_VERIFIED_EVIDENCE), got: $($r2.Body | ConvertTo-Json -Compress)"
        }
        Write-Host "PASS: Suite B Case 2 — Substituted merchant key -> BLOCK (AGENT_CLAIM_MISMATCH_WITH_VERIFIED_EVIDENCE)" -ForegroundColor Green

        # Case 3: Missing merchant trust anchor (Flipkart has NO entry in config/trusted_merchants.json) -> BLOCK
        $r3 = Invoke-Api -BaseUrl $UrlB -Method "POST" -Path "/v1/payments/authorize" -Bearer $tok -Body @{
            tx_id = "TX_PKGB_FLIPKART"; idempotency_key = "ID_PKGB_FLIPKART"; claimed_agent_id = "AGENT_001"
            mission_id = "MISSION_001"; expected_mission_version = 1
            merchant_id = "MERCHANT_FLIPKART"; checkout_domain = "https://flipkart.com"; payee_id = "PAYEE_FLIPKART_001"
            currency = "INR"; expected_total_paise = 50000
            line_items = @(@{ item_id = "TKT-CONCERT-STD"; title = "Concert Ticket Standard"; quantity = 1; unit_price_paise = 50000 })
            price_breakdown = @{ items_subtotal_paise = 50000; tax_paise = 0; shipping_paise = 0; fees = @(); discount_paise = 0; final_payable_paise = 50000 }
            checkout_hash = $bundles.missing_anchor.checkout_hash; ap2_bundle = $bundles.missing_anchor.bundle
        }
        if ($r3.Body.decision -ne "BLOCK" -or $r3.Body.permit_issued -or ($r3.Body.reason_codes -notcontains "AP2_VERIFICATION_FAILED")) {
            throw "Suite B Case 3 (missing anchor) expected BLOCK(AP2_VERIFICATION_FAILED), got: $($r3.Body | ConvertTo-Json -Compress)"
        }
        Write-Host "PASS: Suite B Case 3 — Missing merchant trust anchor (Flipkart) -> BLOCK (AP2_VERIFICATION_FAILED)" -ForegroundColor Green
    } finally {
        $stopOutB = powershell -ExecutionPolicy Bypass -File (Join-Path $TempPkg "scripts\stop-payguard.ps1") 2>&1 | Out-String
        Write-Host $stopOutB.Trim()
        Remove-Item Env:PAYGUARD_ADMIN_TOKEN -ErrorAction SilentlyContinue
        if ($stopOutB -notmatch "shut down gracefully") {
            throw "Suite B expected graceful background shutdown, got: $stopOutB"
        }
    }
    Assert-NoStrayProcesses
} finally {
    if (Test-Path $TempPkg) {
        Remove-Item -Recurse -Force $TempPkg -ErrorAction SilentlyContinue
    }
}

# ── Suite C: Direct packaged binary graceful shutdown verification ──
Write-Host "`n=== Suite C: Packaged Foreground Graceful Shutdown ===" -ForegroundColor Cyan
$PortC = 18088
$StderrFile = Join-Path $env:TEMP ("payguard-fg-stderr-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".log")
$env:PAYGUARD_ADMIN_TOKEN = "pkg-test-admin-suite-c"
$env:PAYGUARD_WORKSPACE_ROOT = $DistPkg
Remove-Item Env:PAYGUARD_PYTHON_BIN -ErrorAction SilentlyContinue
$fgProc = Start-Process -FilePath (Join-Path $DistPkg "payguard-gateway.exe") -ArgumentList @("--listen", "127.0.0.1:$PortC") -RedirectStandardError $StderrFile -PassThru -NoNewWindow
$null = $fgProc.Handle # Preserve process handle in PS 5.1 so ExitCode is populated after exit.
try {
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 150
        try {
            $h = Invoke-Api -BaseUrl "http://127.0.0.1:$PortC" -Method "GET" -Path "/healthz"
            if ($h.Status -eq 200) { $ready = $true; break }
        } catch { }
    }
    if (-not $ready) { throw "Suite C gateway did not become healthy" }

    $evt = [System.Threading.EventWaitHandle]::OpenExisting("Local\PAYGUARD_SHUTDOWN_$($fgProc.Id)")
    try { [void]$evt.Set() } finally { $evt.Dispose() }

    if (-not $fgProc.WaitForExit(8000)) {
        Stop-Process -Id $fgProc.Id -Force -ErrorAction SilentlyContinue
        throw "Suite C gateway did not exit cleanly within 8s"
    }
    if ($fgProc.ExitCode -ne 0) {
        throw "Suite C expected ExitCode 0, got $($fgProc.ExitCode)"
    }
    $logs = Get-Content $StderrFile -Raw
    if ($logs -notmatch "loaded 1 trusted merchant public key") {
        throw "Suite C worker did not log loading trusted_merchants.json: $logs"
    }
    if ($logs -notmatch "payguard-worker: exiting") {
        throw "Suite C worker did not exit cleanly via stdin EOF: $logs"
    }
    Write-Host "PASS: Suite C — ExitCode=0, trusted_merchants.json loaded, Rust worker exited cleanly via EOF" -ForegroundColor Green
} finally {
    Remove-Item Env:PAYGUARD_ADMIN_TOKEN,Env:PAYGUARD_WORKSPACE_ROOT -ErrorAction SilentlyContinue
    if (Test-Path $StderrFile) { Remove-Item -Force $StderrFile -ErrorAction SilentlyContinue }
    if ($null -ne $fgProc -and -not $fgProc.HasExited) {
        Stop-Process -Id $fgProc.Id -Force -ErrorAction SilentlyContinue
    }
}
Assert-NoStrayProcesses

# ── Suite D: Runtime Lifecycle Safety & Stale/PID-Reuse Regression Suite ──
Write-Host "`n=== Suite D: Runtime Lifecycle Safety & Stale/PID-Reuse Regression Suite ===" -ForegroundColor Cyan
$PortD = 18089
$UrlD = "http://127.0.0.1:$PortD"
$PidFileD = Join-Path $DistPkg "run\payguard-gateway.pid"
$StartScriptD = Join-Path $DistPkg "scripts\start-payguard.ps1"
$StopScriptD = Join-Path $DistPkg "scripts\stop-payguard.ps1"
$WorkerBinD = Join-Path $DistPkg "payguard.exe"
$env:PAYGUARD_ADMIN_TOKEN = "pkg-test-admin-suite-d"
Remove-Item Env:PAYGUARD_PYTHON_BIN -ErrorAction SilentlyContinue

function Invoke-ScriptCapture {
    param([string]$ScriptPath, [string[]]$ScriptArgs = @())
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = (& powershell -ExecutionPolicy Bypass -File $ScriptPath @ScriptArgs 2>&1 | Out-String)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    return [pscustomobject]@{ ExitCode = $code; Output = $out }
}

try {
    # D1: Unrelated port occupant must never be killed.
    $dummyListener = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-Command",
        "`$l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $PortD); `$l.Start(); try { Start-Sleep -Seconds 60 } finally { `$l.Stop() }"
    ) -PassThru -WindowStyle Hidden
    try {
        $listening = $false
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Milliseconds 150
            $c = Get-NetTCPConnection -LocalPort $PortD -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $dummyListener.Id }
            if ($c) { $listening = $true; break }
        }
        if (-not $listening) { throw "Suite D1 dummy TcpListener did not bind port $PortD" }

        $d1 = Invoke-ScriptCapture -ScriptPath $StartScriptD -ScriptArgs @("-Background", "-Port", "$PortD")
        if ($d1.ExitCode -eq 0) {
            throw "Suite D1 expected start-payguard.ps1 to fail when unrelated process occupies port $PortD"
        }
        if ($null -eq (Get-Process -Id $dummyListener.Id -ErrorAction SilentlyContinue)) {
            throw "Suite D1 FATAL: unrelated port occupant PID $($dummyListener.Id) was terminated! out=$($d1.Output)"
        }
        Write-Host "PASS: Suite D1 - Unrelated port occupant preserved (refused to kill PID $($dummyListener.Id))" -ForegroundColor Green
    } finally {
        if ($null -ne $dummyListener -and -not $dummyListener.HasExited) {
            Stop-Process -Id $dummyListener.Id -Force -ErrorAction SilentlyContinue
            Wait-Process -Id $dummyListener.Id -Timeout 5 -ErrorAction SilentlyContinue
        }
    }

    # D2: PID reuse / unrelated PID must never be killed by stop-payguard.ps1.
    $sleeper = Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-Command", "Start-Sleep -Seconds 60") -PassThru -WindowStyle Hidden
    try {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $PidFileD) | Out-Null
        [string]$sleeper.Id | Set-Content -Path $PidFileD -NoNewline

        $d2a = Invoke-ScriptCapture -ScriptPath $StopScriptD
        if ($d2a.ExitCode -ne 0) {
            throw "Suite D2a expected exit 0 while cleaning stale unrelated PID file, got $($d2a.ExitCode): $($d2a.Output)"
        }
        if (Test-Path $PidFileD) {
            throw "Suite D2a expected stale PID file to be removed"
        }
        if ($null -eq (Get-Process -Id $sleeper.Id -ErrorAction SilentlyContinue)) {
            throw "Suite D2a FATAL: unrelated PID $($sleeper.Id) from stale PID file was terminated!"
        }

        $d2b = Invoke-ScriptCapture -ScriptPath $StopScriptD -ScriptArgs @("-GatewayPid", "$($sleeper.Id)")
        if ($d2b.ExitCode -eq 0) {
            throw "Suite D2b expected stop-payguard.ps1 -GatewayPid to refuse unrelated process PID $($sleeper.Id)"
        }
        if ($null -eq (Get-Process -Id $sleeper.Id -ErrorAction SilentlyContinue)) {
            throw "Suite D2b FATAL: unrelated PID $($sleeper.Id) passed to -GatewayPid was terminated! out=$($d2b.Output)"
        }
        Write-Host "PASS: Suite D2 - Stale PID file & -GatewayPid refused to kill unrelated PID $($sleeper.Id)" -ForegroundColor Green
    } finally {
        Remove-Item $PidFileD -Force -ErrorAction SilentlyContinue
        if ($null -ne $sleeper -and -not $sleeper.HasExited) {
            Stop-Process -Id $sleeper.Id -Force -ErrorAction SilentlyContinue
            Wait-Process -Id $sleeper.Id -Timeout 5 -ErrorAction SilentlyContinue
        }
    }

    # D3: Duplicate healthy gateway prevention preserves PID file & live instance.
    powershell -ExecutionPolicy Bypass -File $StartScriptD -Background -Port $PortD
    if ($LASTEXITCODE -ne 0) { throw "Suite D3 initial start failed" }

    $h3 = Invoke-Api -BaseUrl $UrlD -Method "GET" -Path "/healthz"
    if ($h3.Status -ne 200 -or $h3.Body.gateway_pid -le 0 -or $h3.Body.worker.pid -le 0) {
        throw "Suite D3 unexpected initial healthz: $($h3.Body | ConvertTo-Json -Compress)"
    }
    $origGwPid = [int]$h3.Body.gateway_pid
    $origWorkerPid = [int]$h3.Body.worker.pid

    $d3Dup = Invoke-ScriptCapture -ScriptPath $StartScriptD -ScriptArgs @("-Background", "-Port", "$PortD")
    if ($d3Dup.ExitCode -eq 0) {
        throw "Suite D3 expected duplicate start-payguard.ps1 to fail while healthy instance is running"
    }
    if (-not (Test-Path $PidFileD)) {
        throw "Suite D3 duplicate start deleted existing PID file! out=$($d3Dup.Output)"
    }
    $h3After = Invoke-Api -BaseUrl $UrlD -Method "GET" -Path "/healthz"
    if ($h3After.Status -ne 200 -or [int]$h3After.Body.gateway_pid -ne $origGwPid -or [int]$h3After.Body.worker.pid -ne $origWorkerPid) {
        throw "Suite D3 existing healthy instance was disrupted: $($h3After.Body | ConvertTo-Json -Compress)"
    }
    Write-Host "PASS: Suite D3 - Duplicate healthy gateway refused; PID file & live PID $origGwPid/$origWorkerPid preserved" -ForegroundColor Green

    # D4: Judge-demo incident reproduction (missing PID file + dead worker -> 503 WORKER_UNAVAILABLE) & self-healing.
    Stop-Process -Id $origWorkerPid -Force -ErrorAction Stop
    $degradedSeen = $false
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 100
        $hDeg = Invoke-Api -BaseUrl $UrlD -Method "GET" -Path "/healthz"
        if ($hDeg.Status -eq 503 -and $hDeg.Body.error_code -eq "WORKER_UNAVAILABLE") {
            $degradedSeen = $true
            break
        }
    }
    if (-not $degradedSeen) {
        throw "Suite D4 expected 503 WORKER_UNAVAILABLE after killing Rust worker PID $origWorkerPid"
    }
    Remove-Item $PidFileD -Force -ErrorAction SilentlyContinue

    powershell -ExecutionPolicy Bypass -File $StartScriptD -Background -Port $PortD
    if ($LASTEXITCODE -ne 0) { throw "Suite D4 self-healing start failed" }

    $h4 = Invoke-Api -BaseUrl $UrlD -Method "GET" -Path "/healthz"
    if ($h4.Status -ne 200 -or [int]$h4.Body.gateway_pid -eq $origGwPid -or [int]$h4.Body.worker.pid -le 0) {
        throw "Suite D4 expected fresh healthy gateway/worker after self-healing: $($h4.Body | ConvertTo-Json -Compress)"
    }
    if ($null -ne (Get-Process -Id $origGwPid -ErrorAction SilentlyContinue)) {
        throw "Suite D4 stale degraded gateway PID $origGwPid still running after self-healing"
    }
    $stopD4 = powershell -ExecutionPolicy Bypass -File $StopScriptD 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $stopD4 -notmatch "shut down gracefully") {
        throw "Suite D4 expected graceful stop after self-healing, got: $stopD4"
    }
    Write-Host "PASS: Suite D4 - Degraded gateway (503, no PID file) replaced safely; fresh instance shut down gracefully" -ForegroundColor Green

    # D5: Orphaned Rust worker cleanup (parent exits immediately).
    $orphanPidRaw = powershell -NoProfile -Command "`$p = Start-Process -FilePath '$WorkerBinD' -ArgumentList @('worker','--provider-mode','approve','--workspace-root','$DistPkg') -WindowStyle Hidden -PassThru; Write-Output `$p.Id"
    $orphanPid = [int](($orphanPidRaw | Out-String).Trim())
    Start-Sleep -Milliseconds 400
    if ($null -eq (Get-Process -Id $orphanPid -ErrorAction SilentlyContinue)) {
        throw "Suite D5 orphan worker PID $orphanPid exited prematurely before cleanup test"
    }
    $stopD5 = powershell -ExecutionPolicy Bypass -File $StopScriptD 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "Suite D5 stop-payguard.ps1 failed during orphan cleanup: $stopD5"
    }
    Assert-NoStrayProcesses
    Write-Host "PASS: Suite D5 - Orphaned Rust worker PID $orphanPid cleaned up safely" -ForegroundColor Green
} finally {
    Remove-Item Env:PAYGUARD_ADMIN_TOKEN -ErrorAction SilentlyContinue
}

Assert-NoStrayProcesses
Write-Host "`nALL PACKAGED RELEASE TESTS PASSED." -ForegroundColor Green
