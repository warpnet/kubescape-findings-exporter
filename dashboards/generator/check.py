"""Static checks of every dashboard JSON in the repository: the rules of README.md and DESIGN.md that a machine
can check. Usage: python3 dashboards/generator/check.py [file.json ...] (default: every *.json in dashboards/).
Exit code 1 on any failure. Standard library only."""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SQL_MAX = 9500  # Grafana refuses 10000 after interpolation; keep headroom
# The one allowed group_left: the owner join on kube-state-metrics series.
OWNER_JOIN = re.compile(r"\* on \(cluster, namespace, pod\) group_left \((workload(, workload_type)?)\)")


def panels(d):
    return {k: v["spec"] for k, v in d["spec"]["elements"].items()}


def queries(p):
    return [q["spec"] for q in p["data"]["spec"]["queries"]]


def overrides(p):
    return p["vizConfig"]["spec"].get("fieldConfig", {}).get("overrides", [])


def props(p, col, prop):
    return [x["value"] for o in overrides(p) if o["matcher"].get("options") == col for x in o["properties"]
            if x["id"] == prop]


def tabs(layout):
    if layout["kind"] == "TabsLayout":
        return [(t["spec"]["title"], t["spec"]["layout"]) for t in layout["spec"]["tabs"]]
    return [("(dashboard)", layout)]


def grid_items(layout):
    if layout["kind"] == "RowsLayout":
        return [i for r in layout["spec"]["rows"] for i in grid_items(r["spec"]["layout"])]
    return layout["spec"]["items"]


def promql(node):
    """Every PromQL string in the dashboard: panel queries, annotations and variables."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("expr", "definition") and isinstance(v, str):
                yield v
            else:
                yield from promql(v)
    elif isinstance(node, list):
        for v in node:
            yield from promql(v)


def promql_problems(expr):
    """Generator slips that Grafana only shows as an empty panel or missing markers: a Python placeholder left in a
    plain string instead of an f-string ("{WL_RE}" in the OOMKill markers, 2026-11-26 to 2026-12-02) and unbalanced
    brackets (its doubled "}}")."""
    bad = [f"unexpanded placeholder {m}" for m in re.findall(r"\{[A-Za-z_][A-Za-z0-9_]*\}", expr)]
    code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', expr)  # brackets inside label values and regexes do not count
    for o, c in ("()", "{}", "[]"):
        if code.count(o) != code.count(c):
            bad.append(f"unbalanced {o}{c}")
    return bad


def check(path):
    d = json.load(open(path))
    bad = []
    if d.get("apiVersion") != "dashboard.grafana.app/v2":
        return [f"not a v2 dashboard ({d.get('apiVersion')})"]
    for expr in promql(d):
        bad += [f"PromQL {p}: {expr[:80]!r}" for p in promql_problems(expr)]
    uid = d["metadata"]["name"]
    if os.path.basename(path) != f"{uid}.json":
        bad.append(f"file name is not <uid>.json (uid {uid})")
    if d["spec"]["timeSettings"].get("hideTimepicker"):
        bad.append("time picker hidden")
    # A hidden variable set by links stays in the URL and narrows tables under filters that say otherwise
    # (DESIGN.md "Big numbers"): narrow a table with its column filters instead.
    # One that is not in the URL narrows nothing: it only shows or hides a tab.
    hidden_vars = [v["spec"]["name"] for v in d["spec"]["variables"]
                   if v["spec"].get("hide") == "hideVariable" and not v["spec"].get("skipUrlSync")]
    if hidden_vars:
        bad.append(f"hidden variables {hidden_vars}: use column filters instead")
    ps = panels(d)
    for name, p in ps.items():
        where = f"{p['title'] or name}"
        for q in queries(p):
            spec = q["query"]["spec"]
            expr = spec.get("expression")
            if q["query"]["group"] == "__expr__" and expr is not None:
                if len(expr) >= SQL_MAX:
                    bad.append(f"{where}: SQL expression {len(expr)} characters (max {SQL_MAX})")
                if expr.count("__url.params") > 1:
                    bad.append(f"{where}: ${{__url.params}} {expr.count('__url.params')} times (it expands to the "
                               "whole URL; use it once)")
                if re.search(r"\b(GREATEST|CONCAT_WS)\s*\(", expr, re.I):
                    bad.append(f"{where}: GREATEST or CONCAT_WS (blocked in Grafana SQL expressions)")
                if re.search(r"<(span|div|a) ", expr):
                    cols = [o["matcher"]["options"] for o in overrides(p)
                            if any(x["id"] == "custom.cellOptions" and x["value"].get("type") == "markdown"
                                   for x in o["properties"])]
                    default = p["vizConfig"]["spec"].get("fieldConfig", {}).get("defaults", {}).get("custom", {})
                    if default.get("cellOptions", {}).get("type") == "markdown":
                        cols.append("(all)")
                    if not cols and p["vizConfig"]["group"] == "table":
                        bad.append(f"{where}: writes HTML but has no markdown column")
            pe = spec.get("expr")
            # Exporter series are served twice during a restart; a group_left on them fails then.
            if pe and "group_left" in OWNER_JOIN.sub("", pe) and re.search(r"kubescape_", pe):
                bad.append(f"{where}: group_left on exporter series (reduce with max by, join with and on)")
        for o in overrides(p):
            col = o["matcher"].get("options")
            cell = [x["value"].get("type") for x in o["properties"] if x["id"] == "custom.cellOptions"]
            if "markdown" in cell and True in props(p, col, "custom.filterable"):
                bad.append(f"{where}: HTML column {col} has a column filter (it would list raw HTML)")
    for n, (title, layout) in enumerate(tabs(d["spec"]["layout"])):
        items = grid_items(layout)
        # Tiles (stat) and text panels may repeat a table's name ("Clusters": a count next to the list).
        names = [ps[i["spec"]["element"]["name"]]["title"] for i in items
                 if ps[i["spec"]["element"]["name"]]["vizConfig"]["group"] not in ("stat", "text")]
        dup = sorted({t for t in names if t and names.count(t) > 1})
        if dup:
            bad.append(f"tab {title}: panel titles not unique: {dup}")
        if n == 0 and len(tabs(d["spec"]["layout"])) > 1:
            continue  # the first tab may open with the verdict (DESIGN.md "Layout")
        first = [i for i in items if i["spec"]["x"] == 0 and i["spec"]["y"] == 0]
        if not first or ps[first[0]["spec"]["element"]["name"]]["vizConfig"]["group"] != "text":
            bad.append(f"tab {title}: does not start with an explanation text panel")
    return bad


def main():
    files = sys.argv[1:] or sorted(os.path.join(ROOT, f) for f in os.listdir(ROOT) if f.endswith(".json"))
    failed = 0
    for f in files:
        problems = check(f)
        for p in problems:
            print(f"FAIL {os.path.basename(f)}: {p}")
        if not problems:
            print(f"ok   {os.path.basename(f)}")
        failed += bool(problems)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
