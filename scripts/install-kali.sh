#!/usr/bin/env bash
# Kept for backwards compatibility: the Linux installer works on every supported distribution.
exec "$(dirname "${BASH_SOURCE[0]}")/install-linux.sh" "$@"
