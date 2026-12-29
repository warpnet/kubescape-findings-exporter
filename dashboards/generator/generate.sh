#!/usr/bin/env bash
# Regenerates every dashboard JSON in dashboards/ from its generator and runs the static checks.
# Usage: dashboards/generator/generate.sh  (from anywhere; Python 3 standard library only)
set -euo pipefail
G=$(cd "$(dirname "$0")" && pwd)
D=$(dirname "$G")
python3 -I "$G/vulnerabilities.py" "$D/kubescape-vulnerabilities.json"
python3 -I "$G/posture.py" "$D/kubescape-posture.json"
python3 -I "$G/check.py"
