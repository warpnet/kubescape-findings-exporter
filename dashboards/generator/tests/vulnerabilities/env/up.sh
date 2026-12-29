#!/usr/bin/env bash
# Starts the local test stack: vuln-www (serves www/<cluster>/metrics), vuln-prom (:3988, scrapes every cluster dir,
# loads rules.yaml) and vuln-grafana (:3989, anonymous Admin, datasource uid prometheus). Idempotent.
set -euo pipefail
E=$(cd "$(dirname "$0")" && pwd)
[ -f "$E/rules.yaml" ] || echo 'groups: []' > "$E/rules.yaml"
{
  echo 'global: {scrape_interval: 10s, evaluation_interval: 10s}'
  echo 'rule_files: [/etc/prometheus/rules.yaml]'
  echo 'scrape_configs:'
  for d in "$E"/www/*/; do
    c=$(basename "$d")
    echo "  - {job_name: $c, metrics_path: /$c/metrics, fallback_scrape_protocol: PrometheusText0.0.4, static_configs: [{targets: ['vuln-www:8000'], labels: {cluster: $c}}]}"
    # lab is scraped a second time under another instance: the duplicate series of an exporter restart.
    if [ "$c" = lab ]; then echo "  - {job_name: lab-restart, metrics_path: /lab/exporter, fallback_scrape_protocol: PrometheusText0.0.4, static_configs: [{targets: ['vuln-www-2:8000'], labels: {cluster: lab}}]}"; fi
  done
} > "$E/prometheus.yml"
docker network create vuln-net >/dev/null 2>&1 || true
docker rm -f vuln-www vuln-www-2 vuln-prom vuln-grafana >/dev/null 2>&1 || true
for n in vuln-www vuln-www-2; do
  docker run -d --name $n --network vuln-net -v "$E/www:/srv:ro" -w /srv python:3.12-alpine python -m http.server 8000 >/dev/null
done
docker run -d --name vuln-prom --network vuln-net -p 3988:9090 -v "$E/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
  -v "$E/rules.yaml:/etc/prometheus/rules.yaml:ro" quay.io/prometheus/prometheus:v3.16.0 >/dev/null
docker run -d --name vuln-grafana --network vuln-net -p 3989:3000 -e GF_AUTH_ANONYMOUS_ENABLED=true \
  -e GF_AUTH_ANONYMOUS_ORG_ROLE=Admin -e GF_AUTH_DISABLE_LOGIN_FORM=true grafana/grafana:13.3.0 >/dev/null
for i in $(seq 1 60); do curl -sf localhost:3989/api/health >/dev/null && curl -sf localhost:3988/-/ready >/dev/null \
  && break; sleep 2; done
curl -s -XPOST -H 'Content-Type: application/json' localhost:3989/api/datasources \
  -d '{"name":"Prometheus","uid":"prometheus","type":"prometheus","url":"http://vuln-prom:9090","access":"proxy","isDefault":true}' >/dev/null
curl -sf localhost:3989/api/health
