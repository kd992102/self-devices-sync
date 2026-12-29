param(
    [Parameter(Mandatory = $true)]
    [string]$VaultPath,
    [string]$ServerUrl = "",
    [string]$VaultId = "",
    [switch]$ForceConfig,
    [switch]$NoPrefill
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$distDir = Join-Path $repoRoot "plugin\dist"
if (-not (Test-Path (Join-Path $distDir "main.js"))) {
    throw "Plugin not built yet. Run 'Set-Location plugin; npm run build' first."
}

$targetDir = Join-Path $VaultPath ".obsidian\plugins\self-devices-sync"
New-Item -ItemType Directory -Force -Path $targetDir | Out-Null

Copy-Item -Force (Join-Path $distDir "main.js") $targetDir
Copy-Item -Force (Join-Path $distDir "manifest.json") $targetDir
Copy-Item -Force (Join-Path $distDir "styles.css") $targetDir

Write-Host "Installed plugin files to: $targetDir"

if ($NoPrefill) {
    Write-Host "Skipped data.json prefill (-NoPrefill)."
    exit 0
}

# Read SYNC_AUTH_TOKEN and optional SYNC_SERVER_URL from .env
$envPath = Join-Path $repoRoot ".env"
$authToken = ""
$envServerUrl = ""
if (Test-Path $envPath) {
    foreach ($line in (Get-Content $envPath)) {
        if ($line -match "^SYNC_AUTH_TOKEN=(.+)$") {
            $authToken = $Matches[1].Trim()
        } elseif ($line -match "^SYNC_SERVER_URL=(.+)$") {
            $envServerUrl = $Matches[1].Trim()
        }
    }
}

# Resolve ServerUrl priority: -ServerUrl param > .env SYNC_SERVER_URL > live Tailscale Serve status
$resolvedUrl = $ServerUrl.Trim()
if (-not $resolvedUrl) {
    $resolvedUrl = $envServerUrl
}
if (-not $resolvedUrl) {
    try {
        $serveOut = docker exec obsidian-sync-tailscale tailscale serve status 2>$null
        if ($serveOut) {
            $match = [regex]::Match(($serveOut -join "`n"), "https://[a-zA-Z0-9.-]+\.ts\.net")
            if ($match.Success) {
                $resolvedUrl = $match.Value
            }
        }
    } catch {
        # Ignore if Docker/Tailscale is not running locally
    }
}

$dataJsonPath = Join-Path $targetDir "data.json"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (Test-Path $dataJsonPath) {
    $existing = Get-Content -Raw -Encoding UTF8 $dataJsonPath | ConvertFrom-Json
    if (-not $existing.settings) {
        $existing | Add-Member -NotePropertyName "settings" -NotePropertyValue ([pscustomobject]@{}) -Force
    }
    if ($resolvedUrl -and ($ForceConfig -or -not $existing.settings.serverUrl)) {
        $existing.settings | Add-Member -NotePropertyName "serverUrl" -NotePropertyValue $resolvedUrl -Force
    }
    if ($authToken -and ($ForceConfig -or -not $existing.settings.authToken)) {
        $existing.settings | Add-Member -NotePropertyName "authToken" -NotePropertyValue $authToken -Force
    }
    if ($VaultId) {
        $existing.settings | Add-Member -NotePropertyName "vaultId" -NotePropertyValue $VaultId -Force
    }

    $json = $existing | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($dataJsonPath, $json, $utf8NoBom)
    Write-Host "Updated existing data.json (preserved sync state & deviceId)."
} else {
    $randChars = -join ((97..122) + (48..57) | Get-Random -Count 4 | ForEach-Object { [char]$_ })
    $initialData = [ordered]@{
        settings = [ordered]@{
            serverUrl            = $resolvedUrl
            authToken            = $authToken
            vaultId              = $VaultId
            deviceId             = "win-$randChars"
            encryptionMode       = "none"
            syncNonTextFiles     = $false
            maxNonTextMB         = 20
            syncObsidianConfig   = $false
            customIgnorePatterns = @()
            autoSyncOnEdit       = $true
            debounceSeconds      = 3
            pollIntervalSeconds  = 30
        }
        state = [ordered]@{
            baseRev      = 0
            baseManifest = [ordered]@{}
            hashCache    = [ordered]@{}
            lastSyncAt   = ""
        }
    }

    $json = $initialData | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($dataJsonPath, $json, $utf8NoBom)
    Write-Host "Created prefilled data.json:"
}

Write-Host "  Server URL : $(if ($resolvedUrl) { $resolvedUrl } else { '(not detected; set SYNC_SERVER_URL in .env or pass -ServerUrl)' })"
Write-Host "  Auth Token : $(if ($authToken) { '*** prefilled from .env ***' } else { '(missing in .env)' })"
Write-Host "  Vault ID   : $(if ($VaultId) { $VaultId } else { '(open Settings to pick from Server Vault list)' })"
Write-Host "Next: Open Obsidian -> Settings -> Community plugins -> Enable 'Self Devices Sync'"
