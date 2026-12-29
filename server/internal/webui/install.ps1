$ErrorActionPreference = "Stop"

$VaultPath = $env:SDS_VAULT
$Code      = $env:SDS_CODE
$ServerUrl = $env:SDS_URL

if (-not $VaultPath) { $VaultPath = Read-Host "Enter your Obsidian Vault folder path" }
if (-not $ServerUrl) { $ServerUrl = Read-Host "Enter your Self Devices Sync Server URL (https://...)" }
if (-not $Code)      { $Code      = Read-Host "Enter the 6-digit pairing code" }

$ServerUrl = $ServerUrl.Trim().TrimEnd("/")
$VaultPath = $VaultPath.Trim().Trim('"')
$Code = ($Code -replace '\D', '')

if ($Code.Length -ne 6) {
    throw "Invalid 6-digit pairing code."
}

$targetDir = Join-Path $VaultPath ".obsidian\plugins\self-devices-sync"
New-Item -ItemType Directory -Force -Path $targetDir | Out-Null

Write-Host "1/3 Downloading Self Devices Sync plugin from $ServerUrl..."
foreach ($f in @("main.js", "manifest.json", "styles.css")) {
    Invoke-WebRequest -Uri "$ServerUrl/plugin/$f" -OutFile (Join-Path $targetDir $f) -UseBasicParsing
}

Write-Host "2/3 Registering device with 6-digit pairing code..."
$hostName = $env:COMPUTERNAME
if (-not $hostName) { $hostName = "windows-pc" }
$claimBody = @{
    code        = $Code
    device_name = $hostName
    platform    = "win"
} | ConvertTo-Json

$claimed = Invoke-RestMethod -Method Post -Uri "$ServerUrl/api/pair/claim" -ContentType "application/json" -Body $claimBody

Write-Host "3/3 Writing device credentials to data.json..."
$dataJsonPath = Join-Path $targetDir "data.json"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if (Test-Path $dataJsonPath) {
    $existing = Get-Content -Raw -Encoding UTF8 $dataJsonPath | ConvertFrom-Json
    if (-not $existing.settings) {
        $existing | Add-Member -NotePropertyName "settings" -NotePropertyValue ([pscustomobject]@{}) -Force
    }
    $existing.settings | Add-Member -NotePropertyName "serverUrl" -NotePropertyValue $ServerUrl -Force
    $existing.settings | Add-Member -NotePropertyName "authToken" -NotePropertyValue $claimed.auth_token -Force
    $existing.settings | Add-Member -NotePropertyName "deviceId"  -NotePropertyValue $claimed.device.id -Force
    $json = $existing | ConvertTo-Json -Depth 10
    [System.IO.File]::WriteAllText($dataJsonPath, $json, $utf8NoBom)
} else {
    $initialData = [ordered]@{
        settings = [ordered]@{
            serverUrl            = $ServerUrl
            authToken            = $claimed.auth_token
            vaultId              = ""
            deviceId             = $claimed.device.id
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
}

Write-Host ""
Write-Host "SUCCESS! Installed & registered device '$($claimed.device.name)' ($($claimed.device.id))." -ForegroundColor Green
Write-Host "Next: Open Obsidian -> Settings -> Community plugins -> Enable 'Self Devices Sync' -> Pick a Vault from the Server list!"
