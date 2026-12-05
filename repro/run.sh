#!/usr/bin/env bash
# Run every case in one engine and print what the browser fetched and ran.
#   ./run.sh chromium      (needs Node and Playwright with Chromium)
#   ./run.sh webkit        (needs xvfb-run, python3-gi and gir1.2-webkit2-4.1)
# Set PYTHON to a Python that can import the system `gi` module if python3 cannot.
set -euo pipefail
cd "$(dirname "$0")"
engine=${1:?usage: run.sh chromium|webkit}
cases="S1 S2 S3 S4 S5 S6 S7 S8 Y1 Y2 Y3"
log=$(mktemp)
python3 server.py >>"$log" 2>&1 &
server=$!
trap 'kill $server' EXIT
sleep 1
for c in $cases; do
  echo "=== $c" >>"$log"
  case $engine in
    chromium) NODE_PATH="${NODE_PATH:-$(npm root -g)}" node run-chromium.cjs "$c" >/dev/null ;;
    webkit) xvfb-run -a "${PYTHON:-python3}" run-webkit.py "$c" >/dev/null 2>&1 ;;
    *) echo "unknown engine: $engine" >&2; exit 2 ;;
  esac
done
grep -v '^PAGE\|^ready' "$log"
