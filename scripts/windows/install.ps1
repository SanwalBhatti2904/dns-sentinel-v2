<#
.SYNOPSIS
  Installs the build tools DNS Sentinel needs on Windows 10/11 (64-bit) and builds it.

.DESCRIPTION
  Checks for Go (>= 1.21), Rust (>= 1.71) and a MinGW-w64 C compiler. Anything missing is
  installed with winget (Go, MSYS2) or the official rustup installer (Rust). The Rust GNU
  toolchain is used so the multi-gigabyte Visual Studio Build Tools are NOT required.

  After installing, the C compiler is tested by compiling and linking a small program. If
  that fails (antivirus often removes or blocks freshly installed compiler files) the script
  shows what is missing, offers to mark the build tools as trusted in Windows Defender
  (administrator rights needed) and reinstalls the compiler files.

.PARAMETER Yes
  Do not ask for confirmation before installing tools. Does NOT add antivirus exclusions.

.PARAMETER TrustTools
  Mark the build-tool folders as trusted in Windows Defender up front (needs administrator).

.PARAMETER NoInstall
  Never install anything; only check and build.
#>
[CmdletBinding()]
param([switch]$Yes, [switch]$NoInstall, [switch]$TrustTools)

$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $Root
. (Join-Path $PSScriptRoot 'common.ps1')

Write-Step "DNS Sentinel installer for Windows"
Test-WindowsSupported
Update-SessionPath
Warn-IfCloudSynced $Root
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

# Files extracted from a downloaded zip carry a "downloaded from the internet" mark that can
# make Windows block scripts and programs. Remove it from this project's own files.
Get-ChildItem -Path $Root -Recurse -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue

$TrustPaths = @(
    'C:\msys64',
    (Join-Path $env:USERPROFILE '.cargo'),
    (Join-Path $env:USERPROFILE '.rustup'),
    (Join-Path $env:LOCALAPPDATA 'dns-sentinel'),
    $Root
)

function Confirm-Step($question) {
    if ($Yes) { return $true }
    $a = Read-Host "$question [Y/n]"
    return ($a -eq '' -or $a -match '^(y|yes)$')
}

# Antivirus exclusions weaken protection, so they are never implied by -Yes.
function Confirm-Trust {
    if ($TrustTools) { return $true }
    Write-Host ""
    Write-Host "Windows Defender (or another antivirus) is the usual reason a freshly installed compiler stops working." -ForegroundColor Yellow
    Write-Host "Marking these folders as trusted stops it from removing the build tools:"
    $TrustPaths | ForEach-Object { Write-Host "      $_" }
    Write-Host "This lowers protection for those folders only; you can remove the exclusions later."
    $a = Read-Host "Mark them as trusted in Windows Defender? [y/N]"
    return ($a -match '^(y|yes)$')
}

function Install-WithWinget($id, $label) {
    if (-not (Test-Cmd winget)) {
        Fail "winget (App Installer) was not found, so '$label' cannot be installed automatically. Install it manually (see docs\PLATFORMS.md), then run this script again."
    }
    Write-Step "Installing $label with winget..."
    & winget install -e --id $id --accept-package-agreements --accept-source-agreements
    # -1978335189 = "already installed / no applicable upgrade"
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne -1978335189) { Fail "winget could not install $label (exit code $LASTEXITCODE)." }
    Update-SessionPath
}

if ($TrustTools) { [void](Add-DefenderTrust $TrustPaths) }

# ---- Go ----
$go = Get-GoVersion
if ($null -eq $go -or $go -lt $MinGo) {
    if ($NoInstall) { Fail "Go $MinGo or newer is required (found: $go)." }
    if (-not (Confirm-Step "Go $MinGo+ is missing or too old. Install Go with winget?")) { Fail "Go is required." }
    Install-WithWinget 'GoLang.Go' 'Go'
    $go = Get-GoVersion
    if ($null -eq $go -or $go -lt $MinGo) { Fail "Go was installed but is not on PATH yet. Close this window, open a new one and run install.bat again." }
}
Write-Ok "Go $go"

# ---- C compiler (MinGW-w64 via MSYS2): needed for the SQLite driver and the Rust GNU toolchain ----
if (-not (Test-Cmd gcc)) {
    if ($NoInstall) { Fail "A MinGW-w64 gcc is required (add it to PATH)." }
    if (-not (Confirm-Step "No C compiler found. Install MSYS2 and the MinGW-w64 gcc (about 1 GB)?")) { Fail "A C compiler is required." }
    if (-not (Test-Path 'C:\msys64\usr\bin\bash.exe')) { Install-WithWinget 'MSYS2.MSYS2' 'MSYS2' }
    if (-not (Test-Path 'C:\msys64\usr\bin\bash.exe')) { Fail "MSYS2 was not found in C:\msys64 after installation." }
    Write-Step "Installing the MinGW-w64 gcc toolchain inside MSYS2..."
    $pacmanOk = $false
    for ($i = 1; $i -le 3; $i++) {
        & 'C:\msys64\usr\bin\bash.exe' -lc 'pacman -Sy --noconfirm --needed mingw-w64-x86_64-gcc'
        if ($LASTEXITCODE -eq 0) { $pacmanOk = $true; break }
        Write-Warn2 "pacman attempt $i of 3 failed (a download mirror may be unreachable). Retrying..."
    }
    if (-not $pacmanOk) { Fail "Installing mingw-w64-x86_64-gcc failed after 3 attempts. Check the internet connection, then run install.bat again." }
    Update-SessionPath
    if (-not (Test-Cmd gcc)) { Fail "gcc was installed but is not on PATH. Close this window, open a new one and run install.bat again." }
}

# Prove that the compiler really works before anything depends on it.
if (-not (Test-GccWorks)) {
    Write-Warn2 "The C compiler is installed but cannot compile and link a test program."
    Show-GccDiagnosis
    if ($NoInstall) { Fail "The C compiler is broken. Run install.bat without -NoInstall to repair it." }
    if (Confirm-Trust) { [void](Add-DefenderTrust $TrustPaths) }
    if (Confirm-Step "Reinstall the compiler files now?") { [void](Repair-Gcc) }
    if (-not (Test-GccWorks)) {
        Show-GccDiagnosis
        Fail @"
The C compiler still cannot link. What to try, in this order:
  1. In Windows Security > Virus & threat protection > Protection history, look for items
     named collect2.exe, cc1.exe or ld.exe (or the folder C:\msys64). Restore them and choose
     'Allow on device', then add C:\msys64 to Exclusions.
  2. Pause real-time protection, run install.bat again, then turn protection back on.
  3. If a third-party antivirus is installed, add C:\msys64 and this project folder to its exclusions.
"@
    }
}
Write-Ok "C compiler works: $((Get-Command gcc).Source)"

# ---- Rust ----
$rust = Get-CargoVersion
if ($null -eq $rust -or $rust -lt $MinRust) {
    if ($NoInstall) { Fail "Rust $MinRust or newer is required (found: $rust)." }
    if (-not (Confirm-Step "Rust $MinRust+ is missing or too old. Install Rust with the official rustup installer?")) { Fail "Rust is required." }
    $init = Join-Path $env:TEMP 'rustup-init.exe'
    Write-Step "Downloading rustup-init.exe from win.rustup.rs..."
    Invoke-WebRequest -UseBasicParsing -Uri 'https://win.rustup.rs/x86_64' -OutFile $init
    & $init -y --default-host x86_64-pc-windows-gnu --default-toolchain stable --profile minimal
    if ($LASTEXITCODE -ne 0) { Fail "The Rust installer failed." }
    Remove-Item -Force $init -ErrorAction SilentlyContinue
    Update-SessionPath
    $rust = Get-CargoVersion
    if ($null -eq $rust -or $rust -lt $MinRust) { Fail "Rust was installed but is not on PATH yet. Close this window, open a new one and run install.bat again." }
}
Write-Ok "Rust $rust"

# ---- build ----
& (Join-Path $PSScriptRoot 'build.ps1')
if ($LASTEXITCODE -ne 0) { exit 1 }
Write-Host ""
Write-Ok "Done. Start the dashboard with:  run-windows.bat   (or  .\scripts\windows\run.ps1)"
Write-Host "    then open http://127.0.0.1:8080"
