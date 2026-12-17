# Maintaining the GitHub repository

Repository: <https://github.com/SanwalBhatti2904/dns-sentinel-v2> (the cloned folder is `dns-sentinel-v2`, matching the folder name used in every command in this project).

## Day-to-day workflow

```bash
git clone https://github.com/SanwalBhatti2904/dns-sentinel-v2.git
cd dns-sentinel-v2
# ... edit files ...
git status
git add -A
git commit -m "Describe the change"
git push origin main            # use the branch name shown by: git branch --show-current
```

GitHub asks you to sign in the first time you push (Git Credential Manager opens the browser on Windows; on Linux use `gh auth login` or a Personal Access Token as the password).

## Continuous integration

Every push and pull request runs `.github/workflows/ci.yml` on **Ubuntu (Go 1.21 and current), Windows and macOS**: Rust tests, Go vet, Go tests, builds and a server smoke test. Check the **Actions** tab; a green check means all platforms built and passed. Please report failures from the Windows or macOS jobs so they can be fixed.

## Publishing ready-to-run downloads

`.github/workflows/release.yml` builds archives for Linux, Windows and macOS when you push a version tag:

```bash
git tag v2.0.0
git push origin v2.0.0
```

The archives appear under **Releases** (users then need no compiler at all: extract, run `install-windows.bat`/`./scripts/run.sh` or start `bin/dns-sentinel` directly).

## Things to keep out of the repository

`.gitignore` already excludes databases (`data/*.db*`), build output (`bin/`, `target/`), local toolchains and backups. Never commit API keys, webhook URLs or capture files containing real traffic.

## Executable bit for the Linux scripts

Git tracks the executable bit. If you add files from Windows, run once:

```powershell
git update-index --chmod=+x scripts/install-kali.sh scripts/install-linux.sh scripts/run.sh scripts/build.sh scripts/install.sh build-release.sh
git commit -m "Make shell scripts executable"
```
