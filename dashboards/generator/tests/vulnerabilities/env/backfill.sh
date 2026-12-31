#!/usr/bin/env bash
# Writes lab's (and a partial prod) state a day ago (gen_metrics.py lab baseline: samples from now-26h to now-22h) into vuln-prom as TSDB
# blocks and restarts it, so offset queries (1d) have a baseline. Run once per stack; run_queries.py does that.
set -euo pipefail
E=$(cd "$(dirname "$0")" && pwd)
for c in lab prod big; do  # prod: a partial baseline (exporter only), for the Changes guard; big: for --time
  f=$(mktemp)
  python3 -I "$E/gen_metrics.py" $c baseline > "$f"
  chmod 644 "$f"
  docker cp "$f" vuln-prom:/tmp/baseline.om
  rm -f "$f"
  docker exec vuln-prom promtool tsdb create-blocks-from openmetrics /tmp/baseline.om /prometheus >/dev/null
done
docker restart vuln-prom >/dev/null
for i in $(seq 1 60); do curl -sf localhost:3988/-/ready >/dev/null && break; sleep 1; done
