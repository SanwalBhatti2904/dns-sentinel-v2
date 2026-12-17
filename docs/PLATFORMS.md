# Supported platforms and requirements

DNS Sentinel is built **from source on your own machine** (Go + Rust + a C compiler), so the same source works on every platform below. Linux and Windows have **separate scripts**, so neither platform's dependencies get in the way of the other.

## Support matrix

| Platform | Status | Notes |
|---|---|---|
| **Windows 10 / 11, 64-bit** (and Server 2016+) | Supported | Needs Windows 10 or newer: current Go (>= 1.21) and Rust (>= 1.78) no longer run on older Windows. |
| **Windows 7, 8, 8.1, Server 2008/2012** | **Not supported** | The Go and Rust toolchains that this project needs dropped these systems (Go 1.21 and Rust 1.78 release notes). |
| **Debian, Ubuntu, Kali, Linux Mint, Pop!_OS, Raspberry Pi OS** (apt) | Supported | Installer uses `apt`. |
| **Fedora, RHEL, Rocky, AlmaLinux** (dnf/yum) | Supported | Installer uses `dnf` (or `yum`). |
| **Arch, Manjaro, EndeavourOS** (pacman) | Supported | Installer uses `pacman`. |
| **openSUSE / SLES** (zypper) | Supported | |
| **Alpine** (apk) | Supported | musl libc. |
| **macOS 10.15+ (Homebrew)** | Best effort | Same Linux script; needs Xcode command-line tools and Homebrew. |
| x86-64 and ARM64 CPUs | Supported | Raspberry Pi 64-bit and Apple Silicon should build the same way. |

### Why Windows 10 is the minimum
* Go 1.21 and later require **Windows 10 or Windows Server 2016** (Go release notes / Go minimum-requirements wiki).
* Rust 1.78 and later require **Windows 10** for the `*-pc-windows-*` targets. Rust offers only experimental Tier-3 `win7` targets that need a self-built compiler, which this project does not use.
* `go.mod` requires Go 1.21 and the committed `Cargo.lock` needs Rust 1.71+ (set by the crates' declared `rust-version`).

## Build requirements

| Tool | Minimum | Why |
|---|---|---|
| Go | 1.21 | engine, API, CLI |
| Rust (cargo) | 1.71 | PCAP worker (`serde`, `serde_json`) |
| C compiler (gcc or clang) | any recent | the SQLite driver (`mattn/go-sqlite3`) uses cgo |
| Internet access | first build only | downloads Go modules and Rust crates |
| Disk / RAM | ~1.5 GB free / 1 GB RAM while compiling | SQLite compiles once; the finished program is small |

The finished program has no runtime dependencies beyond the operating system. A web browser from the last few years (Chrome, Edge, Firefox, Safari with ES modules and `<dialog>`) is needed to view the dashboard.

## Linux

```bash
git clone https://github.com/SanwalBhatti2904/dns-sentinel-v2.git
cd dns-sentinel-v2
./scripts/install-kali.sh      # works on every supported distribution (same as ./scripts/install-linux.sh)
./scripts/run.sh
```

* The installer detects your package manager, installs only what is missing (asking first; `--yes` skips the question) and builds into `./bin`.
* If your distribution packages a Go older than 1.21 (for example Ubuntu 22.04 or Debian 12) it downloads the **official Go toolchain** into `./.toolchain` and verifies its SHA-256 checksum. If Rust is too old it runs the official `rustup` installer into `~/.cargo`. Nothing outside the project and your home directory is touched.
* `--no-packages` builds without touching system packages; `--dry-run` only prints what would happen.
* If the unzip tool dropped the executable bits: `bash scripts/install-linux.sh`, then `bash scripts/run.sh`.

Manual build (any distro):

```bash
# install: go (>=1.21), cargo (>=1.71), gcc, make
./scripts/build.sh && ./scripts/run.sh
```

## Windows 10 / 11

In PowerShell or Command Prompt:

```powershell
cd C:\
git clone https://github.com/SanwalBhatti2904/dns-sentinel-v2.git      # needs Git: winget install Git.Git
cd dns-sentinel-v2
.\install-windows.bat      # installs Go, MSYS2/MinGW gcc and Rust (asks first), then builds
.\run-windows.bat          # starts the dashboard and opens http://127.0.0.1:8080
```

(No Git? Use the green **Code > Download ZIP** button on <https://github.com/SanwalBhatti2904/dns-sentinel-v2>, extract to `C:\dns-sentinel-v2` and run the same two `.bat` files.)

(You can also double-click the two `.bat` files in Explorer. Use a short folder such as `C:\dns-sentinel`, not the Desktop if it is synced by OneDrive.)

* The installer uses **winget** (included with current Windows 10/11) for Go and MSYS2, and the official **rustup** installer for Rust. It selects the **GNU Rust toolchain with MinGW**, so the multi-gigabyte *Visual Studio Build Tools* are **not** required.
* Already have Go/Rust/gcc? It detects and reuses them. `-NoInstall` never installs anything: `.\scripts\windows\install.ps1 -NoInstall`.
* No winget? Install manually: Go from <https://go.dev/dl/>, MSYS2 from <https://www.msys2.org/> followed by `pacman -S mingw-w64-x86_64-gcc` in an MSYS2 shell, Rust from <https://rustup.rs/> (choose the `x86_64-pc-windows-gnu` host), and add `C:\msys64\mingw64\bin` to PATH; then run `.\scripts\windows\build.ps1`.
* The program finds its `web` folder next to `bin`, so a shortcut to `bin\dns-sentinel.exe` also works; data is kept in `data\` in the project folder.
* PowerShell blocks unsigned scripts by default; the `.bat` launchers run the scripts with `-ExecutionPolicy Bypass` for that one script only.

### Windows troubleshooting

* **`install-windows.bat` (with an "s") is the file name.** A typo such as `install-window.bat` gives "not recognized"; the file list in the folder shows the exact names. `ls` does not exist in Command Prompt (use `dir`, or PowerShell).
* **Linker error: `cannot execute '...collect2.exe': CreateProcess: No such file or directory`** (during the Rust build): the MinGW compiler started, but one of its own helper programs is missing. Go, MSYS2 and Rust themselves installed fine. The most likely cause is that **Windows Defender or another antivirus removed or blocked freshly installed compiler files**; an interrupted MSYS2 download is the second most likely. (A project inside a OneDrive folder is *not* the cause of this particular message: the missing file is inside `C:\msys64`.)
  The installer now **tests the compiler by compiling and linking a small program before the long builds**. If that fails it shows which compiler files are missing and any Defender detections, offers to
  1. **mark the build tools as trusted in Windows Defender** (folders `C:\msys64`, `%USERPROFILE%\.cargo`, `%USERPROFILE%\.rustup`, `%LOCALAPPDATA%\dns-sentinel` and the project folder; needs an administrator PowerShell; remove later with `Remove-MpPreference -ExclusionPath <folder>`), and
  2. **reinstall the compiler files** with `pacman`, then tests again.
  To do the trust step up front: `.\install-windows.bat -TrustTools` (as Administrator). `-Yes` never adds antivirus exclusions.
  Manual repair (PowerShell as Administrator):
  ```powershell
  Add-MpPreference -ExclusionPath 'C:\msys64', "$env:USERPROFILE\.cargo", "$env:USERPROFILE\.rustup"
  C:\msys64\usr\bin\bash.exe -lc "pacman -Sy --noconfirm --overwrite '*' mingw-w64-x86_64-gcc mingw-w64-x86_64-binutils"
  gcc --version
  ```
  Then run `install-windows.bat` again. Check Windows Security > Virus & threat protection > Protection history for quarantined `collect2.exe`, `cc1.exe` or `ld.exe` and choose *Restore / Allow on device*.
* **"Could not resolve host: mirror..." during the MSYS2 step:** one download mirror was unreachable. The installer retries; if it persists, open `C:\msys64\msys2.exe`, run `pacman -Syu` (repeat until nothing is left to do) and run the installer again.
* **Project in OneDrive / Dropbox:** the Rust worker is built in `%LOCALAPPDATA%\dns-sentinel\rust-target` and, when started with `run-windows.bat`, the database is kept in `%LOCALAPPDATA%\dns-sentinel\data`, so sync clients cannot lock build files or SQLite's `-wal`/`-shm` files. A plain folder such as `C:\dns-sentinel` is still the most reliable place for the project.
* **"Downloaded from the internet" blocks:** the installer removes that mark from the project's files (`Unblock-File`). To do it by hand: `Get-ChildItem -Recurse | Unblock-File`.
* **SmartScreen / antivirus warns about `dns-sentinel.exe`:** the program is compiled on your machine and is unsigned; this is normal for self-built tools. You can inspect and rebuild it from the source.
* **"gcc is not recognized":** close the window and open a new one (PATH was updated), or run the installer again.
* **Rust build fails with "linker `link.exe` not found":** run `scripts\windows\build.ps1`, which switches to the GNU toolchain automatically.
* **Port in use:** `.\run-windows.bat --port 9090`.
* **Long paths:** extract the project to a short path such as `C:\dns-sentinel`.
* **Still stuck?** Use **WSL2** (Windows Subsystem for Linux): `wsl --install -d Ubuntu`, then follow the Linux instructions inside Ubuntu; open `http://127.0.0.1:8080` in your Windows browser. Or push the project to GitHub and let the `release` workflow build Windows binaries on GitHub's machines (no local compiler needed).

## Verification status (what has actually been run)

| Check | Linux (Ubuntu 24.04) | Windows | Other distros / macOS |
|---|---|---|---|
| Go build, vet, unit + API + database tests, race detector | **run, pass** | cross-compiled and `go vet`-checked for `windows/amd64`; **not executed** | not run |
| Rust worker build + 14 tests | **run, pass** (Cargo 1.75) | **not run** | not run |
| Dashboard UI tests (jsdom) against the real binary | **run, pass** | not run | not run |
| Installer on a real system | **run, pass** (`install-kali.sh` -> `run.sh`) | **not run** (PowerShell was not available) | package-manager selection checked in `--dry-run` with simulated `os-release` files for Ubuntu, Debian, Kali, Mint, Pop!_OS, Fedora, Rocky, Arch, Manjaro, openSUSE, Alpine; installs themselves not run |
| GitHub Actions CI (`.github/workflows/ci.yml`) | provided | provided | provided |

The CI workflow runs the full Go and Rust test suites, builds, and starts the server on **Ubuntu, Windows and macOS** whenever you push the project to GitHub. That is the quickest way to get proof for each platform; please run it and report failures.
