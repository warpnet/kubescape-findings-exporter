#!/usr/bin/env bash
# chrome.sh dom|shot URL [OUT.png] [WxH] [dark|light]: headless Chrome against the local Grafana.
set -euo pipefail
mode=$1 url=$2 out=${3:-/dev/null} size=${4:-1600x2400} theme=${5:-dark}
case "$url" in *\?*) url="$url&theme=$theme&kiosk";; *) url="$url?theme=$theme&kiosk";; esac
P=$(mktemp -d)
C=${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}
args=(--headless=new --disable-gpu --no-first-run --user-data-dir="$P" --window-size="${size/x/,}" --virtual-time-budget=20000 --hide-scrollbars)
# The Overview tab ignored &theme=light in headless Chrome (rendered dark three times, 2026-11-13); the org preference
# works, so set it for the shot and reset it afterwards.
curl -s -o /dev/null -XPUT -H 'Content-Type: application/json' localhost:3989/api/org/preferences -d "{\"theme\":\"$theme\"}"
trap 'curl -s -o /dev/null -XPUT -H "Content-Type: application/json" localhost:3989/api/org/preferences -d "{\"theme\":\"\"}"' EXIT
if [ "$mode" = dom ]; then "$C" "${args[@]}" --dump-dom "$url" 2>/dev/null; else "$C" "${args[@]}" --screenshot="$out" "$url" >/dev/null 2>&1; echo "$out"; fi
rm -rf "$P"
