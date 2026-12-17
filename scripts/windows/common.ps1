# Shared helpers for the DNS Sentinel Windows scripts (dot-sourced; not run directly).

$script:MinGo   = [version]'1.21'
$script:MinRust = [version]'1.71'

function Write-Step($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Write-Ok($m)   { Write-Host "[+] $m" -ForegroundColor Green }
function Write-Warn2($m){ Write-Host "[!] $m" -ForegroundColor Yellow }
function Fail($m)       { Write-Host "[x] $m" -ForegroundColor Red; exit 1 }

function Test-Cmd($name) { return [bool](Get-Command $name -ErrorAction SilentlyContinue) }

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

# Rebuild PATH from the registry (so tools installed a moment ago are found) and
# add the usual install locations of Go, Rust and MSYS2/MinGW.
function Update-SessionPath {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user    = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = "$machine;$user"
    $extras = @(
        (Join-Path $env:USERPROFILE '.cargo\bin'),
        'C:\Program Files\Go\bin',
        'C:\msys64\mingw64\bin'
    )
    foreach ($p in $extras) {
        if ((Test-Path $p) -and ($env:Path -notlike "*$p*")) { $env:Path = "$p;$env:Path" }
    }
}

function Get-GoVersion {
    if (-not (Test-Cmd go)) { return $null }
    $out = (& go version) 2>$null
    if ($out -match 'go(\d+\.\d+)') { return [version]$Matches[1] }
    return $null
}

function Get-CargoVersion {
    if (-not (Test-Cmd cargo)) { return $null }
    $out = (& cargo --version) 2>$null
    if ($out -match '(\d+\.\d+\.\d+)') { return [version]$Matches[1] }
    return $null
}

function Test-WindowsSupported {
    $build = 0
    try { $build = [int](Get-CimInstance Win32_OperatingSystem).BuildNumber } catch { $build = [Environment]::OSVersion.Version.Build }
    if ($build -lt 10240) {
        Fail "Windows 10 (build 10240) or newer is required. This system reports build $build. The current Go (1.21+) and Rust (1.78+) toolchains do not run on Windows 7, 8 or 8.1."
    }
    if (-not [Environment]::Is64BitOperatingSystem) {
        Fail "A 64-bit version of Windows is required."
    }
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
        Write-Warn2 "Windows on ARM64 has not been tested; continuing."
    }
}

function Set-BuildEnvironment {
    Update-SessionPath
    $env:CGO_ENABLED = '1'
    if (Test-Cmd gcc) { $env:CC = 'gcc' }
    # Build the Rust worker in a local, non-synced folder. Cloud-sync clients (OneDrive,
    # Dropbox) can lock freshly built executables, and Cargo runs hundreds of them.
    $env:CARGO_TARGET_DIR = Join-Path $env:LOCALAPPDATA 'dns-sentinel\rust-target'
}

function Test-CloudSyncedPath($path) {
    return ($path -match 'OneDrive|Dropbox|Google Drive|iCloud')
}

# ---- C compiler health ----------------------------------------------------------------

# Compiles, links AND runs a tiny C program. "gcc exists" is not enough: when antivirus
# deletes or blocks compiler helper programs, gcc starts but fails later with
# "cannot execute collect2.exe: CreateProcess: No such file or directory".
function Test-GccWorks {
    if (-not (Test-Cmd gcc)) { return $false }
    $dir = Join-Path $env:TEMP ('dns-sentinel-gcc-test-' + [guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $src = Join-Path $dir 'hello.c'
        $exe = Join-Path $dir 'hello.exe'
        Set-Content -Path $src -Value "#include <stdio.h>`r`nint main(void){printf(`"ok`");return 0;}"
        & gcc $src -o $exe 2>$null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $exe)) { return $false }
        $out = (& $exe 2>$null) -join ''
        return ($out -eq 'ok')
    } catch {
        return $false
    } finally {
        Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
    }
}

# Prints which compiler parts are missing and whether Windows Defender removed anything.
function Show-GccDiagnosis {
    $gccCmd = Get-Command gcc -ErrorAction SilentlyContinue
    if (-not $gccCmd) { Write-Warn2 "gcc was not found on PATH."; return }
    $base = Split-Path (Split-Path $gccCmd.Source -Parent) -Parent
    Write-Host "    gcc: $($gccCmd.Source)"
    # collect2.exe and cc1.exe live under lib\gcc; ld.exe and as.exe under bin. (Searching only
    # these folders keeps the check fast.)
    foreach ($part in @('collect2.exe', 'cc1.exe')) {
        $found = Get-ChildItem -Path (Join-Path $base 'lib\gcc') -Recurse -Filter $part -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) { Write-Host "    $part : present" } else { Write-Host "    $part : MISSING" -ForegroundColor Yellow }
    }
    foreach ($part in @('ld.exe', 'as.exe')) {
        if (Test-Path (Join-Path $base "bin\$part")) { Write-Host "    $part : present" } else { Write-Host "    $part : MISSING" -ForegroundColor Yellow }
    }
    try {
        $hits = Get-MpThreatDetection -ErrorAction Stop | Where-Object { ($_.Resources -join ' ') -match 'msys64|mingw|\.cargo|\.rustup' } | Select-Object -First 5
        foreach ($h in $hits) { Write-Host "    Windows Defender detection: $($h.Resources -join ', ')" -ForegroundColor Yellow }
        if (-not $hits) { Write-Host "    Windows Defender: no detections recorded for these folders" }
    } catch {
        Write-Host "    (Windows Defender history is not available)"
    }
}

# Reinstalls the compiler packages so files removed by antivirus are put back.
function Repair-Gcc {
    $bash = 'C:\msys64\usr\bin\bash.exe'
    if (-not (Test-Path $bash)) { Write-Warn2 "MSYS2 was not found in C:\msys64; cannot repair."; return $false }
    Write-Step "Reinstalling the MinGW compiler files (restores anything antivirus removed)..."
    for ($i = 1; $i -le 3; $i++) {
        & $bash -lc "pacman -Sy --noconfirm --overwrite '*' mingw-w64-x86_64-gcc mingw-w64-x86_64-binutils"
        if ($LASTEXITCODE -eq 0) { Update-SessionPath; return $true }
        Write-Warn2 "pacman attempt $i of 3 failed (a download mirror may be unreachable). Retrying..."
    }
    return $false
}

# Adds Windows Defender folder exclusions for the build tools. Needs administrator rights.
function Add-DefenderTrust($paths) {
    if (-not (Test-Cmd Add-MpPreference)) {
        Write-Warn2 "Windows Defender is not the active antivirus (or its module is unavailable). Add these folders to your antivirus exclusions manually:"
        $paths | ForEach-Object { Write-Host "      $_" }
        return $false
    }
    if (-not (Test-IsAdmin)) {
        Write-Warn2 "Administrator rights are needed to add Defender exclusions. Open PowerShell as Administrator and run:"
        Write-Host ("      Add-MpPreference -ExclusionPath " + (($paths | ForEach-Object { "'$_'" }) -join ','))
        return $false
    }
    try {
        Add-MpPreference -ExclusionPath $paths -ErrorAction Stop
        $now = @((Get-MpPreference).ExclusionPath)
        $missing = @($paths | Where-Object { $now -notcontains $_ })
        if ($missing.Count -gt 0) {
            Write-Warn2 "Windows did not accept the exclusions (Tamper Protection may be on). Add them in Windows Security > Virus & threat protection > Manage settings > Exclusions:"
            $missing | ForEach-Object { Write-Host "      $_" }
            return $false
        }
        Write-Ok "Marked as trusted in Windows Defender: $($paths -join ', ')"
        Write-Host "    To undo later: Remove-MpPreference -ExclusionPath <folder>"
        return $true
    } catch {
        Write-Warn2 "Could not add Defender exclusions: $($_.Exception.Message)"
        return $false
    }
}

function Warn-IfCloudSynced($root) {
    if (Test-CloudSyncedPath $root) {
        Write-Warn2 "This project is inside a cloud-synced folder ($root)."
        Write-Warn2 "Builds are done in a local folder to avoid sync locks, but a plain folder such as C:\dns-sentinel is more reliable."
    }
}
