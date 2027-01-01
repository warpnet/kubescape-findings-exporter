#!/usr/bin/env bash
# Static checks specific to the Vulnerabilities dashboard (tabs, variables, queries); generator/check.py holds the
# rules every dashboard shares. Usage: static.sh [dashboard.json]
set -uo pipefail
D=${1:-$(cd "$(dirname "$0")/../../../.." && pwd)/kubescape-vulnerabilities.json}
OUT=$(mktemp -d)
FAILS=0
ok()   { echo "ok   - $1"; }
bad()  { echo "FAIL - $1"; FAILS=$((FAILS+1)); }
finish() { rm -rf "$OUT"; echo "--- $FAILS failure(s)"; [ "$FAILS" = 0 ] && echo PASS || { echo FAIL; exit 1; }; }
jq -e . $D >/dev/null 2>&1 && ok "valid JSON" || { bad "valid JSON"; finish; }
q() { jq -r "$1" $D; }
eq() { [ "$(q "$1")" = "$2" ] && ok "$3" || bad "$3 (got $(q "$1"))"; }
eq '[.apiVersion, .metadata.name, .spec.title] | join("|")' "dashboard.grafana.app/v2|kubescape-vulnerabilities|Vulnerabilities" "v2, name, title"
eq '[.spec.layout.kind, (.spec.layout.spec.tabs | map(.spec.title) | join(","))] | join("|")' \
  "TabsLayout|Overview,Changes,Workloads,CVEs,Images,Upgrades,Exposure,SLA,Trends and data" "tabs in order"
eq '[.spec.variables[].spec.name] | join(",")' "cluster,namespace,workload,image,cve,severity,show,since,has_sla" \
  "variables in order"
eq '.spec.variables[] | select(.spec.name=="cluster") | [.spec.multi, .spec.includeAll, .spec.current.value] | map(tostring) | join(",")' "false,false," "cluster: single, no default"
eq '[.spec.variables[] | select(.spec.name|test("^(namespace|workload|image|cve)$")) | [.kind, .spec.multi, .spec.includeAll, .spec.allValue] | map(tostring) | join(",")] | unique | join(";")' "QueryVariable,true,true,.*" "namespace/workload/image/cve: multi + All .*"
eq '.spec.variables[] | select(.spec.name=="show") | [.kind, .spec.query, .spec.current.value] | join(",")' "CustomVariable,loaded : relevant,all,relevant" "show: custom loaded (value relevant),all default relevant"
eq '.spec.variables[] | select(.spec.name=="severity") | [.kind, .spec.query, .spec.multi, .spec.includeAll, .spec.allValue] | map(tostring) | join(",")' "CustomVariable,critical,high,medium,true,true,.*" "severity: custom multi + All"
q '[.. | objects | select(has("expr")) | .expr] | .[]' > "$OUT/exprs"
n=$(q '[.. | objects | select(has("expr")) | .expr | select(test("kubescape_(image|workload|cve)_")) | select(test("cluster=\"\\$cluster\"|cluster=~\"\\.\\+\"") | not)] | length')
# cluster=~".+" marks a deliberately fleet-wide query (the All clusters panel).
[ "$n" = 0 ] && ok "every exporter query filters on \$cluster" || bad "every exporter query filters on \$cluster ($n without)"
# The owner join of kube-state-metrics series (WLD) is the one allowed group_left.
n=$(q '[.. | objects | select(has("expr")) | .expr | gsub("\\* on \\(cluster, namespace, pod\\) group_left \\(workload, workload_type\\)"; "") | select(test("kubescape_") and test("group_left"))] | length')
[ "$n" = 0 ] && ok "no group_left on exporter series" || bad "no group_left on exporter series ($n)"
# element names per tab
tab_elems() { q ".spec.layout.spec.tabs[] | select(.spec.title==\"$1\") | [.spec.layout.spec.items[].spec.element.name] | .[]"; }
trends=$(tab_elems "Trends and data" | sort)
for e in $(q '.spec.elements | keys[]'); do
  r=$(q ".spec.elements[\"$e\"].spec.data.spec.queries | map(select(.spec.query.group==\"prometheus\") | .spec.query.spec.range) | any")
  if echo "$trends" | grep -qx "$e"; then :; else
    [ "$r" = false ] || bad "range query outside Trends and data: $e ($(q ".spec.elements[\"$e\"].spec.title"))"
  fi
done
ok "range queries only on Trends and data (failures listed above)"
n=$(q '[.spec.elements[] | select(([.spec.data.spec.queries[].spec.query.spec.expression // ""] | join(" ")) | test("<span|<div")) | select([.spec.vizConfig.spec.fieldConfig.overrides[]?.properties[]? | select(.id=="custom.cellOptions" and .value.type=="markdown")] + [.spec.vizConfig.spec.fieldConfig.defaults.custom.cellOptions? | select(.type=="markdown")] | length == 0) | .spec.title] | length')
[ "$n" = 0 ] && ok "every HTML panel has a markdown cell" || bad "every HTML panel has a markdown cell ($n without)"
for t in Changes Workloads CVEs Images Upgrades Exposure "Trends and data"; do
  first=$(q ".spec.layout.spec.tabs[] | select(.spec.title==\"$t\") | .spec.layout.spec.items | map(select(.spec.y==0 and .spec.x==0)) | .[0].spec.element.name")
  [ "$(q ".spec.elements[\"$first\"].spec.vizConfig.group")" = text ] && ok "$t starts with an explanation" || bad "$t starts with an explanation"
done
eq '[.spec.elements[] | .spec.title] | group_by(.) | map(select(length>1) | .[0]) | join(",")' "" "panel titles unique"
# Name columns must not be HTML links (the column filter would list raw HTML); links are Grafana data links.
n=$(q '[.spec.elements[] | .spec.data.spec.queries[].spec.query.spec.expression // "" | select(test("<a href=\\\"/d/"))] | length')
# Exceptions: the funnel, To do today (two links in one CVE cell; a data link opens one URL per column) and the
# Verdict (the workloads new or resolved since yesterday, inside the banner text).
[ "$n" -le 3 ] && ok "no HTML links to tabs in tables (only the funnel, To do and Verdict)" || bad "no HTML links to tabs in tables ($n panels)"
n=$(q '[.spec.elements[] | .spec.vizConfig.spec.fieldConfig.overrides[]? | select(any(.properties[]; .id=="custom.cellOptions" and .value.type=="markdown")) | select(any(.properties[]; .id=="custom.filterable" and .value==false) | not)] | length')
[ "$n" = 0 ] && ok "HTML columns have no column filter" || bad "HTML columns have no column filter ($n)"
# Grafana refuses SQL expressions over 10000 characters (sse.sql.query_too_long); keep headroom for substitutions.
n=$(q '[.spec.elements[].spec.data.spec.queries[].spec.query.spec.expression // "" | length] | max')
[ "$n" -lt 9500 ] && ok "SQL expressions under 9500 characters (longest $n)" || bad "SQL expressions under 9500 characters (longest $n)"
eq '.spec.timeSettings.hideTimepicker' "false" "time picker shown"
# Links between tabs keep the picked time range: __url_time_range, or __url.params (which holds from and to).
n=$(q '[.. | strings | select(test("/d/kubescape-vulnerabilities")) | select(test("__url_time_range|__url\\.params") | not)] | length')
[ "$n" = 0 ] && ok "every dashboard link keeps the time range" || bad "every dashboard link keeps the time range ($n without)"
# ${__url.params} expands to the whole URL (hundreds of characters) in the browser, after the length check above: at
# most once per expression (seen 2026-11-18: five of them pushed Change summary over 10000 on lab).
n=$(q '[.spec.elements[].spec.data.spec.queries[].spec.query.spec.expression // "" | [scan("__url\\.params")] | length] | max')
[ "$n" -le 1 ] && ok "\${__url.params} at most once per SQL expression" || bad "\${__url.params} at most once per SQL expression (max $n)"
# Changes: Alert, Change, Reason and Exposure have a column filter, so they are plain values (pills), not HTML.
for c in Alert Change Reason Exposure; do
  f=$(q "[.spec.elements[] | select(.spec.title==\"Changes\") | .spec.vizConfig.spec.fieldConfig.overrides[] | select(.matcher.options==\"$c\") | .properties[] | select(.id==\"custom.filterable\") | .value] | last")
  t=$(q "[.spec.elements[] | select(.spec.title==\"Changes\") | .spec.vizConfig.spec.fieldConfig.overrides[] | select(.matcher.options==\"$c\") | .properties[] | select(.id==\"custom.cellOptions\") | .value.type] | last")
  [ "$f" = true ] && [ "$t" = pill ] && ok "Changes: $c is a filterable pill" || bad "Changes: $c is a filterable pill (filterable $f, cell $t)"
done
finish
