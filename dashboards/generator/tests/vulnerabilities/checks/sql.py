"""sql.py: run one SQL expression over named PromQL table queries on the local Grafana. Dev helper.
Usage from python: from sql import run; run("SELECT ...", {"V": "promql"})"""
import json
import urllib.error
import urllib.request


def run(sql, exprs, cluster="lab"):
    qs = [{"refId": k, "hide": True, "datasource": {"uid": "prometheus", "type": "prometheus"},
           "expr": e.replace("$cluster", cluster), "instant": True, "range": False, "format": "table"}
          for k, e in exprs.items()]
    qs.append({"refId": "S", "datasource": {"uid": "__expr__", "type": "__expr__"}, "type": "sql",
               "expression": sql.replace("$cluster", cluster)})
    r = urllib.request.Request("http://localhost:3989/api/ds/query", method="POST",
                               headers={"Content-Type": "application/json"},
                               data=json.dumps({"from": "now-1h", "to": "now", "queries": qs}).encode())
    try:
        res = json.load(urllib.request.urlopen(r, timeout=30))
    except urllib.error.HTTPError as e:
        res = json.load(e)
    s = res.get("results", {}).get("S", {})
    if s.get("error"):
        return "ERR " + s["error"][:300]
    if not s.get("frames"):
        return "NO FRAMES " + json.dumps(res)[:300]
    f = s["frames"][0]
    names = [x["name"] for x in f["schema"]["fields"]]
    vals = f["data"]["values"]
    return [dict(zip(names, row)) for row in zip(*vals)] if vals else []
