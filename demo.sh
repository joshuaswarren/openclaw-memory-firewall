#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077
export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
if [[ $(uname -s) != Linux ]]; then
  echo 'Run on Linux. Host root is refused; a container already running as root is allowed.' >&2
  exit 1
fi
cache=${XDG_CACHE_HOME:-$HOME/.cache}/openclaw-memory-firewall
mkdir -p "$cache"
# No inherited agent config, cloud credentials, proxy settings or model keys.
exec env -i PATH="$PATH" HOME="$cache" LANG=C.UTF-8 python3 -I -u lab/start.py "$@"
