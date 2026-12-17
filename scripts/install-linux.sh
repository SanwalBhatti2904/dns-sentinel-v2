#!/usr/bin/env bash
# DNS Sentinel - installer for Linux (and macOS with Homebrew).
#
#   ./scripts/install-linux.sh            find the package manager, install build tools, build
#   ./scripts/install-linux.sh --yes      do not ask for confirmation
#   ./scripts/install-linux.sh --no-packages   build only; do not touch system packages
#   ./scripts/install-linux.sh --dry-run  show what would be done
#
# Supported package managers: apt (Debian, Ubuntu, Kali, Mint, Pop!_OS ...),
# dnf/yum (Fedora, RHEL, Rocky, Alma ...), pacman (Arch, Manjaro, EndeavourOS ...),
# zypper (openSUSE), apk (Alpine), brew (macOS).
# If the packaged Go (>= 1.21) or Rust (>= 1.71) is too old, the official
# toolchains are installed locally (Go into ./.toolchain, Rust via rustup).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MIN_GO="1.21"
MIN_RUST="1.71"
ASSUME_YES=0; DRY=0; NO_PKG=0; NO_BUILD=0

for a in "$@"; do
  case "$a" in
    -y|--yes) ASSUME_YES=1 ;;
    --dry-run) DRY=1 ;;
    --no-packages|--no-apt) NO_PKG=1 ;;
    --no-build) NO_BUILD=1 ;;
    -h|--help) sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $a (try --help)" >&2; exit 2 ;;
  esac
done

log()  { printf '[*] %s\n' "$*"; }
ok()   { printf '[+] %s\n' "$*"; }
warn() { printf '[!] %s\n' "$*" >&2; }
die()  { printf '[x] %s\n' "$*" >&2; exit 1; }
run()  { if [ "$DRY" -eq 1 ]; then printf '[dry-run] %s\n' "$*"; else "$@"; fi; }

# a >= b for dotted versions (portable: no sort -V needed)
ver_ge() {
  awk -v a="$1" -v b="$2" 'BEGIN{split(a,x,".");split(b,y,".");for(i=1;i<=3;i++){p=x[i]+0;q=y[i]+0;if(p>q)exit 0;if(p<q)exit 1}exit 0}'
}

# Put locally installed toolchains first on PATH.
CARGO_BIN="${CARGO_HOME:-$HOME/.cargo}/bin"
export PATH="$ROOT/.toolchain/go/bin:$CARGO_BIN:$PATH"

go_version()    { command -v go    >/dev/null 2>&1 && go version 2>/dev/null | awk '{print $3}' | sed 's/^go//; s/[^0-9.].*//' || true; }
cargo_version() { command -v cargo >/dev/null 2>&1 && cargo --version 2>/dev/null | awk '{print $2}' | sed 's/[^0-9.].*//' || true; }
go_ok()    { v="$(go_version)";    [ -n "$v" ] && ver_ge "$v" "$MIN_GO"; }
cargo_ok() { v="$(cargo_version)"; [ -n "$v" ] && ver_ge "$v" "$MIN_RUST"; }
have_cc()  { command -v gcc >/dev/null 2>&1 || command -v cc >/dev/null 2>&1 || command -v clang >/dev/null 2>&1; }

# ---- package manager detection ----
detect_pm() {
  if [ "$(uname -s)" = "Darwin" ] && [ -z "${DNS_SENTINEL_OS_RELEASE:-}" ]; then echo brew; return; fi
  local osr="${DNS_SENTINEL_OS_RELEASE:-/etc/os-release}" id="" like=""
  if [ -r "$osr" ]; then
    # shellcheck source=/dev/null
    id="$( . "$osr"; printf '%s' "${ID:-}" )"
    # shellcheck source=/dev/null
    like="$( . "$osr"; printf '%s' "${ID_LIKE:-}" )"
  fi
  local t
  for t in $id $like; do
    case "$t" in
      debian|ubuntu|kali|linuxmint|pop|raspbian|elementary|zorin|parrot|neon|devuan) echo apt; return ;;
      fedora|rhel|centos|rocky|almalinux|ol|amzn|nobara)
        if command -v dnf >/dev/null 2>&1 || [ -n "${DNS_SENTINEL_OS_RELEASE:-}" ]; then echo dnf; else echo yum; fi; return ;;
      arch|manjaro|endeavouros|garuda|artix|cachyos) echo pacman; return ;;
      opensuse*|suse|sles|sled) echo zypper; return ;;
      alpine|postmarketos) echo apk; return ;;
    esac
  done
  local pm
  for pm in apt-get dnf yum pacman zypper apk; do
    if command -v "$pm" >/dev/null 2>&1; then
      case "$pm" in apt-get) echo apt ;; *) echo "$pm" ;; esac
      return
    fi
  done
  echo unknown
}

pkgs_for() {
  case "$1" in
    apt)     echo "golang-go gcc libc6-dev make cargo curl ca-certificates" ;;
    dnf|yum) echo "golang gcc make cargo curl ca-certificates" ;;
    pacman)  echo "go gcc make rust curl ca-certificates" ;;
    zypper)  echo "go gcc make cargo curl ca-certificates" ;;
    apk)     echo "go gcc musl-dev make cargo curl ca-certificates" ;;
    brew)    echo "go rust" ;;
    *)       echo "" ;;
  esac
}

confirm() {
  [ "$ASSUME_YES" -eq 1 ] && return 0
  [ -t 0 ] || return 0
  printf '%s [Y/n] ' "$1"
  local ans; read -r ans || ans=""
  case "$ans" in n|N|no|NO) return 1 ;; *) return 0 ;; esac
}

install_packages() {
  local pm="$1" pkgs; pkgs="$(pkgs_for "$pm")"
  [ -n "$pkgs" ] || { warn "Unsupported system: install Go >= $MIN_GO, Rust >= $MIN_RUST, a C compiler and make manually, then re-run with --no-packages."; return 1; }
  local sudo=""
  if [ "$pm" != "brew" ] && [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then sudo="sudo"
    else warn "Root rights are needed. Run as root, or install these packages yourself: $pkgs"; return 1; fi
  fi
  log "Package manager: $pm. Packages: $pkgs"
  confirm "Install these packages now?" || { warn "Skipped package installation."; return 0; }
  case "$pm" in
    apt)    run $sudo apt-get update; run $sudo apt-get install -y $pkgs ;;
    dnf)    run $sudo dnf install -y $pkgs ;;
    yum)    run $sudo yum install -y $pkgs ;;
    pacman) run $sudo pacman -S --needed --noconfirm $pkgs ;;
    zypper) run $sudo zypper --non-interactive install $pkgs ;;
    apk)    run $sudo apk add --no-cache $pkgs ;;
    brew)   command -v brew >/dev/null 2>&1 || { warn "Homebrew is required on macOS: https://brew.sh"; return 1; }
            run brew install $pkgs ;;
  esac
}

# ---- local toolchains when the distribution's are too old ----
sha256_check() { # file expected
  if command -v sha256sum >/dev/null 2>&1; then echo "$2  $1" | sha256sum -c - >/dev/null
  else echo "$2  $1" | shasum -a 256 -c - >/dev/null; fi
}

install_local_go() {
  command -v curl >/dev/null 2>&1 || die "curl is required to download Go. Install curl and retry."
  local os arch json file sha tmp
  os="$(uname -s | tr 'A-Z' 'a-z')"
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;; aarch64|arm64) arch=arm64 ;; armv7l|armv6l) arch=armv6l ;; i386|i686) arch=386 ;;
    *) die "Unsupported CPU architecture: $(uname -m). Install Go >= $MIN_GO manually from https://go.dev/dl/" ;;
  esac
  log "Go $(go_version) is missing or older than $MIN_GO; installing the official Go toolchain into ./.toolchain (no root needed)."
  confirm "Download Go from go.dev now?" || die "Go >= $MIN_GO is required."
  if [ "$DRY" -eq 1 ]; then printf '[dry-run] download latest stable go for %s/%s from https://go.dev/dl/ and verify its SHA-256\n' "$os" "$arch"; return 0; fi
  json="$(curl -fsSL 'https://go.dev/dl/?mode=json' | tr -d ' \n\r')" || die "Could not reach go.dev."
  file="$(printf '%s' "$json" | grep -o "\"filename\":\"go[0-9.]*\\.$os-$arch\\.tar\\.gz\"" | head -n1 | sed 's/.*:"\(.*\)"/\1/')"
  [ -n "$file" ] || die "No official Go download found for $os/$arch."
  sha="$(printf '%s' "$json" | grep -o "{[^{}]*\"filename\":\"$file\"[^{}]*}" | head -n1 | sed -n 's/.*"sha256":"\([a-f0-9]\{64\}\)".*/\1/p')"
  [ -n "$sha" ] || die "Could not read the checksum for $file; refusing to install an unverified toolchain."
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' RETURN
  curl -fSL -o "$tmp/go.tgz" "https://go.dev/dl/$file"
  sha256_check "$tmp/go.tgz" "$sha" || die "Checksum mismatch for $file; aborting."
  rm -rf "$ROOT/.toolchain/go"; mkdir -p "$ROOT/.toolchain"
  tar -C "$ROOT/.toolchain" -xzf "$tmp/go.tgz"
  export PATH="$ROOT/.toolchain/go/bin:$PATH"
  command -v go >/dev/null 2>&1 || die "Go was unpacked but 'go' was not found in $ROOT/.toolchain/go/bin."
  ok "Installed $(go version)"
}

install_local_rust() {
  command -v curl >/dev/null 2>&1 || die "curl is required to install Rust. Install curl and retry."
  log "Rust $(cargo_version) is missing or older than $MIN_RUST; installing the official toolchain with rustup (into ~/.cargo)."
  confirm "Download and run the rustup installer from sh.rustup.rs?" || die "Rust >= $MIN_RUST is required."
  if [ "$DRY" -eq 1 ]; then printf '[dry-run] curl https://sh.rustup.rs | sh -s -- -y --profile minimal\n'; return 0; fi
  curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
  # rustup installs under $CARGO_HOME (default ~/.cargo)
  export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
  command -v cargo >/dev/null 2>&1 || die "rustup finished but 'cargo' was not found in ${CARGO_HOME:-$HOME/.cargo}/bin. Open a new shell (or add that directory to PATH) and re-run this script."
  ok "Installed $(cargo --version)"
}

# ---- main ----
log "DNS Sentinel installer ($(uname -s) $(uname -m))"
PM="$(detect_pm)"

need_pkgs=0
have_cc            || need_pkgs=1
command -v make >/dev/null 2>&1 || need_pkgs=1
command -v go    >/dev/null 2>&1 || need_pkgs=1
command -v cargo >/dev/null 2>&1 || need_pkgs=1

if [ "$NO_PKG" -eq 1 ]; then
  log "Skipping system packages (--no-packages)."
elif [ "$need_pkgs" -eq 1 ] || [ "$DRY" -eq 1 ]; then
  [ "$PM" != "unknown" ] || die "No supported package manager found. Install Go >= $MIN_GO, Rust >= $MIN_RUST, a C compiler and make, then run with --no-packages."
  install_packages "$PM" || true
else
  ok "Build tools already installed; no packages needed."
fi

go_ok    || install_local_go
cargo_ok || install_local_rust

if [ "$DRY" -eq 0 ]; then
  have_cc || die "No C compiler found (gcc/clang). It is required by the SQLite driver. Install gcc and retry."
  [ -n "$(go_version)" ]    || die "Go is installed but its version could not be read ('go version' failed)."
  [ -n "$(cargo_version)" ] || die "Rust is installed but its version could not be read ('cargo --version' failed)."
  ok "Go $(go_version), Rust $(cargo_version), C compiler: $(command -v gcc || command -v cc || command -v clang)"
fi

if [ "$NO_BUILD" -eq 1 ] || [ "$DRY" -eq 1 ]; then
  log "Not building (--no-build or --dry-run)."
  exit 0
fi

"$ROOT/scripts/build.sh"
echo
ok "Done. Start the dashboard with:  ./scripts/run.sh"
echo "    then open http://127.0.0.1:8080"
