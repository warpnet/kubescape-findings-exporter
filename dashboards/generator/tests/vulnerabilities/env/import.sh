#!/usr/bin/env bash
# import.sh <dashboard.json>: create or replace the dashboard in the local Grafana (v2 API).
set -euo pipefail
B=localhost:3989/apis/dashboard.grafana.app/v2/namespaces/default/dashboards
n=$(jq -r .metadata.name "$1")
curl -s -XDELETE "$B/$n" >/dev/null || true
curl -s -XPOST -H 'Content-Type: application/json' "$B" -d @"$1" | jq -r '"imported " + (.metadata.name // ("ERROR " + (.message // "?")))'
