<#
.SYNOPSIS
  Starts the DNS Sentinel dashboard on Windows.
.PARAMETER Open
  Also open the dashboard in your default browser.
.EXAMPLE
  .\scripts\windows\run.ps1 -Open
  .\scripts\windows\run.ps1 --port 9090
#>
param(
    [switch]$Open,
    [Parameter(ValueFromRemainingArguments = $true)] [string[]]$ServeArgs
)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $Root

if (-not (Test-Path '.\bin\dns-sentinel.exe')) {
    Write-Host "[x] bin\dns-sentinel.exe not found. Build it first: scripts\windows\install.bat" -ForegroundColor Red
    exit 1
}
if (-not (Test-Path '.\bin\dns-pcap-worker.exe')) {
    Write-Host "[!] bin\dns-pcap-worker.exe is missing; the PCAP Analyzer needs it (run scripts\windows\build.ps1)." -ForegroundColor Yellow
}

# SQLite keeps rapidly changing -wal/-shm files; cloud-sync clients (OneDrive ...) interfere
# with them. Keep the database in a local folder when the project is in a synced folder.
if ($Root -match 'OneDrive|Dropbox|Google Drive|iCloud') {
    $env:DNS_SENTINEL_DATA_DIR = Join-Path $env:LOCALAPPDATA 'dns-sentinel\data'
    New-Item -ItemType Directory -Force -Path $env:DNS_SENTINEL_DATA_DIR | Out-Null
    Write-Host "[i] The project is in a cloud-synced folder; the database is kept in $env:DNS_SENTINEL_DATA_DIR" -ForegroundColor Cyan
} else {
    New-Item -ItemType Directory -Force -Path data | Out-Null
}

if ($Open) {
    Start-Job -ScriptBlock { Start-Sleep -Seconds 2; Start-Process 'http://127.0.0.1:8080' } | Out-Null
}
Write-Host "Starting DNS Sentinel (dashboard defaults to http://127.0.0.1:8080; Ctrl+C to stop)"
& .\bin\dns-sentinel.exe serve @ServeArgs
