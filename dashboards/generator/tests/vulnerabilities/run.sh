#!/usr/bin/env bash
# The Vulnerabilities dashboard's query tests: starts a local Prometheus and Grafana 13.3 with synthetic data (a day of
# history is backfilled), runs every panel's queries through Grafana and compares the output with checks/expect.py,
# then runs the static checks. The alert and recording rules are the chart's (chart/files/rules.yaml, rendered with
# helm). Needs Docker, Python 3, helm, yq, jq and curl. Ports 3988 (Prometheus) and 3989 (Grafana).
# Usage: dashboards/generator/tests/vulnerabilities/run.sh [--down]   (--down stops the stack afterwards)
set -euo pipefail
T=$(cd "$(dirname "$0")" && pwd)
D=$(cd "$T/../../.." && pwd)  # dashboards/
python3 -I "$D/generator/vulnerabilities.py" "$D/kubescape-vulnerabilities.json"
# rules.sh first: it writes the rule file and the metrics directories that up.sh builds the scrape jobs from, and
# Prometheus only reads the rules at start. up.sh always starts a fresh stack.
bash "$T/env/rules.sh"
bash "$T/env/up.sh" >/dev/null
# The expectations need the vulnerability alerts: about 30 s after a cold start (scrapes, then a rule evaluation).
for i in $(seq 1 60); do
  [ "$(curl -s 'localhost:3988/api/v1/query?query=count(ALERTS%7Bcluster%3D%22lab%22%7D)' | jq -r '.data.result[0].value[1] // 0')" != 0 ] \
    && break
  sleep 2
done
rc=0
python3 -I "$T/checks/run_queries.py" "$D/kubescape-vulnerabilities.json" | tail -3 || rc=1
bash "$T/checks/static.sh" "$D/kubescape-vulnerabilities.json" | tail -2 || rc=1
if [ "${1:-}" = --down ]; then
  docker rm -f vuln-www vuln-www-2 vuln-prom vuln-grafana >/dev/null; docker network rm vuln-net >/dev/null
fi
exit $rc
