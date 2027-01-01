#!/usr/bin/env bash
# Writes env/rules.yaml: the chart's PrometheusRule as a plain rule file, without for/keep_firing_for (test copy only,
# so ALERTS fires at the first evaluation). Also regenerates the metrics of every cluster.
set -euo pipefail
E=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$E/../../../../.." && pwd)
for tool in helm yq; do
  command -v $tool >/dev/null || { echo "rules.sh: needs $tool" >&2; exit 1; }
done
# --namespace: helm would otherwise take the namespace of the current kube context; gen_metrics.py uses kubescape.
# The ...Restricted alerts are warnings here, so the tests also cover an alert with another severity than its default.
helm template x "$ROOT/chart" --namespace kubescape --set prometheusRule.enabled=true \
  --set prometheusRule.alerts.VulnerabilityRelevantCriticalRestricted.severity=warning \
  --set prometheusRule.alerts.VulnerabilityRelevantKEVRestricted.severity=warning \
  | yq 'select(.kind == "PrometheusRule") | .spec
        | del(.groups[].rules[].for) | del(.groups[].rules[]."keep_firing_for")' > "$E/rules.yaml"
for c in lab dev tool prod stage sla old rst big; do
  mkdir -p "$E/www/$c"; python3 -I "$E/gen_metrics.py" $c > "$E/www/$c/metrics"
done
python3 -I "$E/gen_metrics.py" lab exporter > "$E/www/lab/exporter"
