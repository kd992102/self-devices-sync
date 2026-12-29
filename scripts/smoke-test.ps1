param(
    [string]$BaseUrl = "http://127.0.0.1:8080",
    [string]$Vault = "smoke-test"
)

$ErrorActionPreference = "Stop"

$envPath = Join-Path $PSScriptRoot "..\.env"
$token = (Get-Content $envPath | Where-Object { $_ -like "SYNC_AUTH_TOKEN=*" }) -replace "^SYNC_AUTH_TOKEN=", ""
if (-not $token) {
    throw "SYNC_AUTH_TOKEN not found in .env"
}

$headers = @{ Authorization = "Bearer $token" }

function Get-Sha256Hex([byte[]]$bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($bytes))).Replace("-", "").ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

Write-Host "1. Testing /api/ping..."
$ping = Invoke-RestMethod -Uri "$BaseUrl/api/ping" -Headers $headers
Write-Host ("   OK: version={0} git_mirror={1}" -f $ping.version, $ping.git_mirror_enabled)

Write-Host "2. Registering vault '$Vault' and fetching initial manifest..."
Invoke-RestMethod -Method Post -Uri "$BaseUrl/api/vaults" -Headers $headers -ContentType "application/json" -Body (@{ vault_id = $Vault } | ConvertTo-Json) | Out-Null
$m0 = Invoke-RestMethod -Uri "$BaseUrl/api/vaults/$Vault/manifest" -Headers $headers
$baseRev = [int64]$m0.rev
Write-Host "   Current rev: $baseRev"

$ts = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$contentV1 = [System.Text.Encoding]::UTF8.GetBytes("# Smoke Test`nVersion 1 at $ts`n")
$hashV1 = Get-Sha256Hex $contentV1

Write-Host "3. Checking missing blobs..."
$missing = Invoke-RestMethod -Method Post -Uri "$BaseUrl/api/vaults/$Vault/blobs/missing" -Headers $headers -ContentType "application/json" -Body (@{ hashes = @($hashV1) } | ConvertTo-Json)
Write-Host ("   Missing count: {0}" -f $missing.missing.Count)

Write-Host "4. Uploading blob v1 ($hashV1)..."
$putRes = Invoke-RestMethod -Method Put -Uri "$BaseUrl/api/vaults/$Vault/blobs/$hashV1" -Headers $headers -ContentType "application/octet-stream" -Body $contentV1
Write-Host ("   Uploaded size={0} existed={1}" -f $putRes.size, $putRes.existed)

Write-Host "5. Device A committing rev $($baseRev + 1)..."
$commit1Body = @{
    base_rev  = $baseRev
    device_id = "smoke-device-a"
    message   = "create note v1"
    changes   = @(
        @{
            path       = "Notes/hello.md"
            op         = "upsert"
            hash       = $hashV1
            size       = $contentV1.Length
            mtime_ms   = $ts
            encryption = "none"
            is_text    = $true
        }
    )
} | ConvertTo-Json -Depth 5
$c1 = Invoke-RestMethod -Method Post -Uri "$BaseUrl/api/vaults/$Vault/commit" -Headers $headers -ContentType "application/json" -Body $commit1Body
Write-Host ("   Committed rev={0}" -f $c1.rev)

Write-Host "6. Testing optimistic lock 409 Conflict with stale base_rev=$baseRev..."
$gotConflict = $false
try {
    Invoke-RestMethod -Method Post -Uri "$BaseUrl/api/vaults/$Vault/commit" -Headers $headers -ContentType "application/json" -Body $commit1Body | Out-Null
} catch {
    if ($_.Exception.Response.StatusCode.value__ -eq 409) {
        $gotConflict = $true
        Write-Host "   OK: Received expected 409 Conflict!"
    } else {
        throw
    }
}
if (-not $gotConflict) { throw "Expected 409 Conflict but commit succeeded" }

Write-Host "7. Device B uploading v2 and committing rev $($c1.rev + 1)..."
$contentV2 = [System.Text.Encoding]::UTF8.GetBytes("# Smoke Test`nVersion 1 at $ts`nLine added by Device B`n")
$hashV2 = Get-Sha256Hex $contentV2
Invoke-RestMethod -Method Put -Uri "$BaseUrl/api/vaults/$Vault/blobs/$hashV2" -Headers $headers -ContentType "application/octet-stream" -Body $contentV2 | Out-Null

$commit2Body = @{
    base_rev  = [int64]$c1.rev
    device_id = "smoke-device-b"
    message   = "append line on device b"
    changes   = @(
        @{
            path       = "Notes/hello.md"
            op         = "upsert"
            hash       = $hashV2
            size       = $contentV2.Length
            mtime_ms   = $ts + 1000
            encryption = "none"
            is_text    = $true
        }
    )
} | ConvertTo-Json -Depth 5
$c2 = Invoke-RestMethod -Method Post -Uri "$BaseUrl/api/vaults/$Vault/commit" -Headers $headers -ContentType "application/json" -Body $commit2Body
Write-Host ("   Committed rev={0}" -f $c2.rev)

Write-Host "8. Verifying snapshot at rev $($c1.rev) and file history..."
$snap1 = Invoke-RestMethod -Uri "$BaseUrl/api/vaults/$Vault/revisions/$($c1.rev)" -Headers $headers
$hist = Invoke-RestMethod -Uri "$BaseUrl/api/vaults/$Vault/history?path=Notes/hello.md" -Headers $headers
$dlV1 = Invoke-WebRequest -Uri "$BaseUrl/api/vaults/$Vault/blobs/$hashV1" -Headers $headers -UseBasicParsing
if ([System.Text.Encoding]::UTF8.GetString($dlV1.Content) -ne [System.Text.Encoding]::UTF8.GetString($contentV1)) {
    throw "Downloaded blob v1 bytes mismatch!"
}
Write-Host ("   Snapshot rev {0} files={1}, file history entries={2}" -f $snap1.rev, $snap1.files.Count, $hist.entries.Count)
Write-Host "ALL API SMOKE TESTS PASSED!"
