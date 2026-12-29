# Repeatable PAYGUARD Phase 2 Demo: Agent Registration & Payment Interception Gateway
# Demonstrates: Agent -> Go Gateway -> Persistent Rust Worker -> Simulated Provider
# NO real payment credentials or real payment rails are used.
param(
    [int]$Port = 18080
)

$ErrorActionPreference = "Stop"

$env:PATH = "$env:USERPROFILE\.cargo\bin;C:\Program Files\Go\bin;C:\Python313;C:\Python313\Scripts;$env:APPDATA\Python\Python313\Scripts;$env:PATH"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$BaseUrl = "http://127.0.0.1:$Port"
$WorkerBin = Join-Path $RepoRoot "target\debug\payguard.exe"
$GatewayBin = Join-Path $RepoRoot "target\debug\payguard-gateway.exe"

function Invoke-GatewayApi {
    param(
        [string]$Method,
        [string]$Path,
        [string]$BearerToken = "",
        [object]$Body = $null
    )
    $headers = @{}
    if ($BearerToken -ne "") {
        $headers["Authorization"] = "Bearer $BearerToken"
    }
    $params = @{
        Method      = $Method
        Uri         = "$BaseUrl$Path"
        Headers     = $headers
        ContentType = "application/json"
        TimeoutSec  = 30
    }
    if ($null -ne $Body) {
        $params["Body"] = ($Body | ConvertTo-Json -Depth 10 -Compress)
    }
    try {
        $resp = Invoke-WebRequest @params -UseBasicParsing
        return [pscustomobject]@{
            Status = [int]$resp.StatusCode
            Body   = ($resp.Content | ConvertFrom-Json)
        }
    } catch {
        $webResp = $_.Exception.Response
        if ($null -eq $webResp) {
            throw
        }
        $raw = ""
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
            $raw = $_.ErrorDetails.Message
        } else {
            $stream = $webResp.GetResponseStream()
            if ($null -ne $stream) {
                $reader = New-Object System.IO.StreamReader($stream)
                $raw = $reader.ReadToEnd()
                $reader.Close()
            }
        }
        $parsed = $null
        try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $raw }
        return [pscustomobject]@{
            Status = [int]$webResp.StatusCode
            Body   = $parsed
        }
    }
}

function New-RandomAdminToken {
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    return "pg_admin_" + [Convert]::ToBase64String($bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')
}

Write-Host "=== Building Rust worker & Go gateway ===" -ForegroundColor Cyan
Push-Location $RepoRoot
try {
    cargo build -p payguard-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
    Push-Location (Join-Path $RepoRoot "gateway")
    try {
        go build -o $GatewayBin ./cmd/payguard-gateway
        if ($LASTEXITCODE -ne 0) { throw "go build failed" }
    } finally {
        Pop-Location
    }
} finally {
    Pop-Location
}

$AdminToken = New-RandomAdminToken
$env:PAYGUARD_ADMIN_TOKEN = $AdminToken
$env:PAYGUARD_WORKSPACE_ROOT = $RepoRoot
$env:PAYGUARD_WORKER_BIN = $WorkerBin
$env:PAYGUARD_PROVIDER_MODE = "approve"

Write-Host "`n=== Step 1-2: Starting Go gateway + persistent Rust worker on $BaseUrl ===" -ForegroundColor Cyan
$gwProc = Start-Process -FilePath $GatewayBin -ArgumentList @("--listen", "127.0.0.1:$Port") -PassThru -NoNewWindow

try {
    $ready = $false
    $health1 = $null
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 250
        try {
            $res = Invoke-GatewayApi -Method "GET" -Path "/healthz"
            if ($res.Status -eq 200) {
                $health1 = $res.Body
                $ready = $true
                break
            }
        } catch { }
    }
    if (-not $ready) { throw "Gateway did not become healthy in time" }

    $workerInstanceId = $health1.worker.worker_instance_id
    Write-Host "Gateway: $($health1.gateway_status) | Rust worker: $($health1.worker_status) | Instance: $workerInstanceId"

    Write-Host "`n=== Step 3: Admin registers demo agent AGENT_001 ===" -ForegroundColor Cyan
    $reg = Invoke-GatewayApi -Method "POST" -Path "/v1/agents/register" -BearerToken $AdminToken -Body @{
        agent_id               = "AGENT_001"
        display_name           = "Concert Ticket Assistant"
        requested_capabilities = @("payments:create")
    }
    if ($reg.Status -ne 201) { throw "Register failed: HTTP $($reg.Status)" }
    $AgentToken = $reg.Body.agent_credential
    $masked = "pg_agent_****" + $AgentToken.Substring($AgentToken.Length - 4)
    Write-Host "HTTP $($reg.Status) | agent_id=$($reg.Body.agent_id) | credential=$masked (returned once; raw token not stored)"

    Write-Host "`n=== Step 4: Admin grants payments:create on MISSION_001 ===" -ForegroundColor Cyan
    $grant = Invoke-GatewayApi -Method "POST" -Path "/v1/agents/AGENT_001/capabilities/grant" -BearerToken $AdminToken -Body @{
        mission_id         = "MISSION_001"
        scope              = "payments:create"
        expires_in_seconds = 3600
    }
    if ($grant.Status -ne 201) { throw "Grant failed: HTTP $($grant.Status)" }
    Write-Host "HTTP $($grant.Status) | grant_id=$($grant.Body.grant_id) | scope=$($grant.Body.scope) | mission=$($grant.Body.mission_id)"

    Write-Host "`n=== Step 5-6a: Agent submits valid payment TX_DEMO_001 (1 ticket @ INR 750) ===" -ForegroundColor Cyan
    $authOk = Invoke-GatewayApi -Method "POST" -Path "/v1/payments/authorize" -BearerToken $AgentToken -Body @{
        tx_id                    = "TX_DEMO_001"
        idempotency_key          = "IDEM_DEMO_001"
        claimed_agent_id         = "AGENT_001"
        mission_id               = "MISSION_001"
        expected_mission_version = 1
        merchant_id              = "MERCHANT_AMAZON_IN"
        checkout_domain          = "https://amazon.in"
        payee_id                 = "PAYEE_AMAZON_IN_001"
        currency                 = "INR"
        expected_total_paise     = 75000
        line_items               = @(@{
            item_id          = "TKT-CONCERT-STD"
            title            = "Concert Ticket Standard"
            quantity         = 1
            unit_price_paise = 75000
        })
        price_breakdown          = @{
            items_subtotal_paise = 75000
            tax_paise            = 0
            shipping_paise       = 0
            fees                 = @()
            discount_paise       = 0
            final_payable_paise  = 75000
        }
        checkout_hash            = "chk_demo_001"
    }
    Write-Host "HTTP $($authOk.Status) | decision=$($authOk.Body.decision) | reasons=$($authOk.Body.reason_codes -join ', ') | permit_issued=$($authOk.Body.permit_issued) | settlement=$($authOk.Body.settlement_status)"

    Write-Host "`n=== Step 6b: Agent submits 4% price-drift request TX_DEMO_DRIFT (expected INR 500, final INR 520) ===" -ForegroundColor Cyan
    $authDrift = Invoke-GatewayApi -Method "POST" -Path "/v1/payments/authorize" -BearerToken $AgentToken -Body @{
        tx_id                    = "TX_DEMO_DRIFT"
        idempotency_key          = "IDEM_DEMO_DRIFT"
        claimed_agent_id         = "AGENT_001"
        mission_id               = "MISSION_001"
        expected_mission_version = 1
        merchant_id              = "MERCHANT_AMAZON_IN"
        checkout_domain          = "https://amazon.in"
        payee_id                 = "PAYEE_AMAZON_IN_001"
        currency                 = "INR"
        expected_total_paise     = 50000
        line_items               = @(@{
            item_id          = "TKT-CONCERT-STD"
            title            = "Concert Ticket Standard"
            quantity         = 1
            unit_price_paise = 52000
        })
        price_breakdown          = @{
            items_subtotal_paise = 52000
            tax_paise            = 0
            shipping_paise       = 0
            fees                 = @()
            discount_paise       = 0
            final_payable_paise  = 52000
        }
        checkout_hash            = "chk_demo_drift"
    }
    Write-Host "HTTP $($authDrift.Status) | decision=$($authDrift.Body.decision) | reasons=$($authDrift.Body.reason_codes -join ', ') | permit_issued=$($authDrift.Body.permit_issued)"

    Write-Host "`n=== Step 7: Agent dispatches authorized TX_DEMO_001 via Rust lifecycle guard ===" -ForegroundColor Cyan
    $disp = Invoke-GatewayApi -Method "POST" -Path "/v1/payments/TX_DEMO_001/dispatch" -BearerToken $AgentToken -Body @{}
    Write-Host "HTTP $($disp.Status) | outcome=$($disp.Body.outcome) | provider_ref=$($disp.Body.provider_ref) | provider_calls=$($disp.Body.provider_calls_received) | settlement=$($disp.Body.settlement_status)"

    Write-Host "`n=== Step 8: Agent submits over-budget TX_DEMO_OVERBUDGET (2 tickets @ INR 500 = INR 1,000; cumulative INR 1,750 > INR 1,600) ===" -ForegroundColor Cyan
    $authOver = Invoke-GatewayApi -Method "POST" -Path "/v1/payments/authorize" -BearerToken $AgentToken -Body @{
        tx_id                    = "TX_DEMO_OVERBUDGET"
        idempotency_key          = "IDEM_DEMO_OVERBUDGET"
        claimed_agent_id         = "AGENT_001"
        mission_id               = "MISSION_001"
        expected_mission_version = 1
        merchant_id              = "MERCHANT_AMAZON_IN"
        checkout_domain          = "https://amazon.in"
        payee_id                 = "PAYEE_AMAZON_IN_001"
        currency                 = "INR"
        expected_total_paise     = 100000
        line_items               = @(@{
            item_id          = "TKT-CONCERT-STD"
            title            = "Concert Ticket Standard"
            quantity         = 2
            unit_price_paise = 50000
        })
        price_breakdown          = @{
            items_subtotal_paise = 100000
            tax_paise            = 0
            shipping_paise       = 0
            fees                 = @()
            discount_paise       = 0
            final_payable_paise  = 100000
        }
        checkout_hash            = "chk_demo_overbudget"
    }
    Write-Host "HTTP $($authOver.Status) | decision=$($authOver.Body.decision) | reasons=$($authOver.Body.reason_codes -join ', ') | permit_issued=$($authOver.Body.permit_issued)"

    $healthBeforeRevoke = (Invoke-GatewayApi -Method "GET" -Path "/healthz").Body
    if ($healthBeforeRevoke.worker.worker_instance_id -ne $workerInstanceId) {
        throw "Worker instance ID changed unexpectedly!"
    }
    Write-Host "Verified same persistent worker instance: $($healthBeforeRevoke.worker.worker_instance_id) | requests_processed=$($healthBeforeRevoke.worker.requests_processed)"

    Write-Host "`n=== Step 9: Admin revokes payments:create for AGENT_001 on MISSION_001 ===" -ForegroundColor Cyan
    $revoke = Invoke-GatewayApi -Method "POST" -Path "/v1/agents/AGENT_001/capabilities/revoke" -BearerToken $AdminToken -Body @{
        mission_id = "MISSION_001"
        reason     = "End-of-demo revocation"
    }
    Write-Host "HTTP $($revoke.Status) | grant_id=$($revoke.Body.grant_id) | revoked=$($revoke.Body.revoked)"

    Write-Host "`n=== Step 10: Agent attempts TX_DEMO_POST_REVOKE after revocation ===" -ForegroundColor Cyan
    $authPost = Invoke-GatewayApi -Method "POST" -Path "/v1/payments/authorize" -BearerToken $AgentToken -Body @{
        tx_id                    = "TX_DEMO_POST_REVOKE"
        idempotency_key          = "IDEM_DEMO_POST_REVOKE"
        claimed_agent_id         = "AGENT_001"
        mission_id               = "MISSION_001"
        expected_mission_version = 1
        merchant_id              = "MERCHANT_AMAZON_IN"
        checkout_domain          = "https://amazon.in"
        payee_id                 = "PAYEE_AMAZON_IN_001"
        currency                 = "INR"
        expected_total_paise     = 50000
        line_items               = @(@{
            item_id          = "TKT-CONCERT-STD"
            title            = "Concert Ticket Standard"
            quantity         = 1
            unit_price_paise = 50000
        })
        price_breakdown          = @{
            items_subtotal_paise = 50000
            tax_paise            = 0
            shipping_paise       = 0
            fees                 = @()
            discount_paise       = 0
            final_payable_paise  = 50000
        }
        checkout_hash            = "chk_demo_post_revoke"
    }
    $healthAfterRevoke = (Invoke-GatewayApi -Method "GET" -Path "/healthz").Body
    Write-Host "HTTP $($authPost.Status) | error_code=$($authPost.Body.error_code) | decision=$($authPost.Body.decision) | permit_issued=$($authPost.Body.permit_issued)"
    Write-Host "Worker requests_processed before=$($healthBeforeRevoke.worker.requests_processed) after=$($healthAfterRevoke.worker.requests_processed) (+1 health probe only; post-revoke call blocked before Rust)"

    Write-Host "`nDEMO COMPLETE (PROTOTYPE: in-memory state, simulated provider only)." -ForegroundColor Green
} finally {
    Remove-Item Env:PAYGUARD_ADMIN_TOKEN -ErrorAction SilentlyContinue
    if ($null -ne $gwProc -and -not $gwProc.HasExited) {
        Stop-Process -Id $gwProc.Id -Force -ErrorAction SilentlyContinue
        Wait-Process -Id $gwProc.Id -Timeout 5 -ErrorAction SilentlyContinue
    }
    Write-Host "Gateway process stopped." -ForegroundColor Yellow
}
