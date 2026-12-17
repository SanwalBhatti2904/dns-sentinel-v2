<#
.SYNOPSIS
  Builds the Rust PCAP worker and the Go program into .\bin (Windows 10/11, 64-bit).
  Normally called by install.ps1; run it directly after changing the source.
#>
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location $Root
. (Join-Path $PSScriptRoot 'common.ps1')

Test-WindowsSupported
Set-BuildEnvironment
Warn-IfCloudSynced $Root

foreach ($t in @('go', 'cargo', 'gcc')) {
    if (-not (Test-Cmd $t)) { Fail "'$t' was not found. Run scripts\windows\install.bat first." }
}

# Prove the C compiler can link before the long builds depend on it.
if (-not (Test-GccWorks)) {
    Write-Warn2 "The C compiler cannot compile and link a test program:"
    Show-GccDiagnosis
    Fail "Run scripts\windows\install.bat: it can reinstall the compiler files and mark the build tools as trusted in Windows Defender."
}

# Use the GNU Rust toolchain when the Microsoft C++ build tools (link.exe) are not installed.
if ((Test-Cmd rustc) -and ((& rustc -vV) -match 'host: .*msvc') -and (-not (Test-Cmd link.exe))) {
    if (Test-Cmd rustup) {
        Write-Step "Microsoft C++ build tools not found; using the Rust GNU toolchain with MinGW instead."
        & rustup toolchain install stable-x86_64-pc-windows-gnu --profile minimal
        if ($LASTEXITCODE -ne 0) { Fail "Could not install the Rust GNU toolchain." }
        $env:RUSTUP_TOOLCHAIN = 'stable-x86_64-pc-windows-gnu'
    }
}

New-Item -ItemType Directory -Force -Path bin, data, $env:CARGO_TARGET_DIR | Out-Null

Write-Step "Building the Rust PCAP worker (in $env:CARGO_TARGET_DIR)..."
& cargo build --release --locked --manifest-path rust\dns-pcap-worker\Cargo.toml
if ($LASTEXITCODE -ne 0) { Fail "Building the Rust worker failed (see the messages above). See docs\PLATFORMS.md, section 'Windows troubleshooting'." }
Copy-Item -Force (Join-Path $env:CARGO_TARGET_DIR 'release\dns-pcap-worker.exe') bin\dns-pcap-worker.exe

Write-Step "Building the Go program (the first build downloads modules and compiles SQLite; this can take a few minutes)..."
& go build -trimpath -ldflags "-s -w" -o bin\dns-sentinel.exe .\cmd\dns-sentinel
if ($LASTEXITCODE -ne 0) { Fail "Building the Go program failed (see the messages above). See docs\PLATFORMS.md, section 'Windows troubleshooting'." }

& .\bin\dns-sentinel.exe version
Write-Ok "Built bin\dns-sentinel.exe and bin\dns-pcap-worker.exe"
