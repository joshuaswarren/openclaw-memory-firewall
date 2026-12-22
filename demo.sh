#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
umask 077

run_docker() {
  local port=8765 args=() next_port=0
  for arg in "$@"; do
    if [[ $next_port == 1 ]]; then
      port=$arg
      next_port=0
    elif [[ $arg == --port ]]; then
      next_port=1
    elif [[ $arg == --port=* ]]; then
      port=${arg#--port=}
    fi
    args+=("$arg")
  done
  local has_check=0 has_smoke=0 has_bind=0
  for arg in "${args[@]}"; do
    [[ $arg == --check ]] && has_check=1
    [[ $arg == --smoke ]] && has_smoke=1
    [[ $arg == --bind || $arg == --bind=* ]] && has_bind=1
  done
  if [[ $has_check == 0 && $has_smoke == 0 && $has_bind == 0 ]]; then
    args+=(--bind 0.0.0.0)
  fi
  if ! command -v docker >/dev/null 2>&1; then
    echo 'docker not found; install Docker or run on a Linux host with unprivileged namespaces.' >&2
    exit 2
  fi
  local cache=${XDG_CACHE_HOME:-$HOME/.cache}/openclaw-memory-firewall
  mkdir -p "$cache"
  exec docker run --rm --init \
    --cap-add SYS_ADMIN --cap-add NET_ADMIN \
    --security-opt apparmor=unconfined \
    -p "127.0.0.1:${port}:${port}" \
    -v "$PWD:/app:ro" -v "$cache:/cache" -w /app \
    -e HOME=/cache -e LANG=C.UTF-8 -e DEBIAN_FRONTEND=noninteractive \
    python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 bash -lc '
      set -euo pipefail
      apt-get update -qq
      apt-get install -y -qq --no-install-recommends curl ca-certificates iproute2 util-linux >/dev/null
      exec python3 -I -u lab/start.py "$@"
    ' _ "${args[@]}"
}

if [[ ${1:-} == --docker ]]; then
  shift
  run_docker "$@"
fi

export PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
if [[ $(uname -s) != Linux ]]; then
  echo 'Native mode requires Linux. On macOS, run `./demo.sh --docker --check` or use a Linux VM.' >&2
  exit 1
fi
cache=${XDG_CACHE_HOME:-$HOME/.cache}/openclaw-memory-firewall
mkdir -p "$cache"
# No inherited agent config, cloud credentials, proxy settings or model keys.
exec env -i PATH="$PATH" HOME="$cache" LANG=C.UTF-8 python3 -I -u lab/start.py "$@"
