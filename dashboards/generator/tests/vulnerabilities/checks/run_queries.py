"""Runs the Vulnerabilities dashboard's queries through the local Grafana (localhost:3989) the way the frontend would
(variables substituted), fails on any query error, then checks the expectations in expect.py.
Usage: python3 -I run_queries.py [dashboard.json] (default: dashboards/kubescape-vulnerabilities.json).
Needs env/up.sh running; refreshes the scenario metrics first."""
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import expect  # noqa: E402

ENV = os.path.join(HERE, "..", "env")
DEFAULTS = {"namespace": ".*", "workload": ".*", "image": ".*", "cve": ".*", "severity": ".*", "show": "relevant",
            "since": "1d"}


def refresh_metrics():
    """Timestamps in the scenario are relative to now; rewrite them and wait for one scrape."""
    for c in ("lab", "dev", "tool", "prod", "stage", "sla"):
        with open(os.path.join(ENV, "www", c, "metrics"), "w") as f:
            subprocess.run([sys.executable, "-I", os.path.join(ENV, "gen_metrics.py"), c], stdout=f, check=True)
    with open(os.path.join(ENV, "www", "lab", "exporter"), "w") as f:
        subprocess.run([sys.executable, "-I", os.path.join(ENV, "gen_metrics.py"), "lab", "exporter"], stdout=f,
                       check=True)
    time.sleep(12)


def backfill_once():
    """Writes lab's baseline a day ago into vuln-prom (env/backfill.sh) unless a previous run already did."""
    q = urllib.parse.quote('count(max_over_time(kubescape_cve_exporter_last_success_timestamp_seconds{cluster="prod"}'
                           '[1h] offset 24h))')
    if json.load(urllib.request.urlopen(f"http://localhost:3988/api/v1/query?query={q}"))["data"]["result"]:
        return
    subprocess.run(["bash", os.path.join(ENV, "backfill.sh")], check=True)


def subst(s, v):
    for k in v:
        s = s.replace("${" + k + ":queryparam}", f"var-{k}={v[k]}")
    for k in sorted(v, key=len, reverse=True):
        s = s.replace("${" + k + "}", v[k]).replace("$" + k, v[k])
    return s


def run_element(el, v):
    qs = []
    for q in el["spec"]["data"]["spec"]["queries"]:
        q = q["spec"]
        if q["query"]["group"] == "__expr__":
            qs.append({"refId": q["refId"], "datasource": {"uid": "__expr__", "type": "__expr__"}, "type": "sql",
                       "expression": subst(q["query"]["spec"]["expression"], v)})
        else:
            spec = dict(q["query"]["spec"])
            spec["expr"] = subst(spec["expr"], v)
            qs.append({"refId": q["refId"], "hide": q["hidden"], "datasource": {"uid": "prometheus",
                       "type": "prometheus"}, **spec})
    if not qs:
        return None, []
    req = urllib.request.Request("http://localhost:3989/api/ds/query", method="POST",
                                 headers={"Content-Type": "application/json"},
                                 data=json.dumps({"from": v.get("__to", "now") + "-1h" if "__to" in v else "now-1h",
                                                  "to": v.get("__to", "now"),
                                                  "queries": qs}).encode())
    try:
        res = json.load(urllib.request.urlopen(req))
    except urllib.error.HTTPError as e:
        res = json.load(e)
    errs = [f"{k}: {r.get('error')}" for k, r in res.get("results", {}).items() if r.get("error")]
    if "message" in res and not res.get("results"):
        errs.append(res["message"])
    hidden = {q["refId"] for q in qs if q.get("hide")}
    shown = [k for k in res.get("results", {}) if k not in hidden]
    frames = [f for k in shown for f in res["results"][k].get("frames", [])]
    return frames, errs


def rows_of(frames):
    """Rows of all shown frames: dicts of column name -> value. A range frame becomes one row of its last values."""
    rows = []
    for f in frames:
        names = [fl.get("config", {}).get("displayNameFromDS") or fl["name"] for fl in f["schema"]["fields"]]
        vals = f["data"]["values"]
        n = len(vals[0]) if vals else 0
        for i in range(n):
            rows.append({names[j]: vals[j][i] for j in range(len(names))})
    return rows


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "..", "..", "..",
                                                              "kubescape-vulnerabilities.json")
    d = json.load(open(path))
    if d.get("apiVersion") != "dashboard.grafana.app/v2":
        print("FAIL - not a v2 dashboard")
        sys.exit(1)
    backfill_once()
    refresh_metrics()
    by_title = {e["spec"]["title"]: e for e in d["spec"]["elements"].values()}
    bad = 0
    for cluster in ("lab", "dev", "tool", "prod", "stage", "sla"):
        for name, el in d["spec"]["elements"].items():
            _, errs = run_element(el, {"cluster": cluster, **DEFAULTS})
            for e in errs:
                print(f"FAIL - query error {cluster} {el['spec']['title']}: {e}")
                bad += 1
    results = {}
    for key in expect.EXPECT:
        title, cluster, show = key[:3]
        over = dict(key[3]) if len(key) > 3 else {}
        if title not in by_title:
            results[key] = None
            continue
        frames, errs = run_element(by_title[title], {**DEFAULTS, "cluster": cluster, "show": show, **over})
        results[key] = rows_of(frames) if not errs else errs
    problems = expect.check(results)
    for p in problems:
        print("FAIL -", p)
    ok = len(expect.EXPECT) - len({p.split(":")[0] for p in problems})
    print(f"--- expectations: {len(expect.EXPECT)}, query errors: {bad}, problems: {len(problems)}")
    if bad or problems:
        print("FAIL")
        sys.exit(1)
    print("PASS")


if __name__ == "__main__":
    main()
