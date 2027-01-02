"""Shared building blocks of the dashboard generators: the colour tokens and components of DESIGN.md and the Grafana 13
v2 plumbing (panels, grid, queries, variables). A generator imports what it needs:

    from lib import RED, AMBER, GREEN, NEUTRAL, SEV, banner, by, chip, elements, grid, html, sql, text, var, width

Panels are written in Grafana's classic shape ({"type", "title", "targets", "fieldConfig", "options", ...}) and turned
into v2 elements by grid(). New dashboards use these helpers instead of writing their own, so they look the same."""
import itertools

# --- colour tokens (DESIGN.md "Colour") -------------------------------------------------------------------------------

RED = "#E02F44"        # broken now, act now
AMBER = "#FF9830"      # attention, a warning
GREEN = "#56A64B"      # fine, fixed, a fix exists
NEUTRAL = "#6E6E6E"    # unknown, no data, zero, informational
GREY = "#8E8E8E"       # low severity, "no advice yet"
BLUE = "#3274D9"       # exposure: a fact, not a judgement
SEV = {"critical": "#8F3BB8", "high": "#E02F44", "medium": "#FF9830", "low": "#8E8E8E"}

# --- SQL and PromQL ---------------------------------------------------------------------------------------------------


def sql_str(s):
    """A Python string as an SQL string literal."""
    return "'" + s.replace("'", "''") + "'"


def fill(expr, label, value="-"):
    """Sets an absent label to value: Prometheus drops empty labels, and an SQL expression needs every column."""
    return f'label_replace({expr}, "{label}", "{value}", "{label}", "")'


def with_columns(expr, *labels):
    """Adds a placeholder row (value 0, every label "-") so the SQL tables exist with all their columns even when the
    query has no result; the SQL skips it."""
    placeholder = "vector(0)"
    for label in labels:
        placeholder = fill(placeholder, label)
    return f"({expr}) or {placeholder}"


def sql(expression):
    """The panel's SQL expression (refId SQL): the only shown query of an HTML panel."""
    return {"refId": "SQL", "sql": expression}


def target(ref, expr, legend=None, instant=True):
    """A Prometheus query as time series (instant by default; range for graphs)."""
    t = {"refId": ref, "expr": expr, "format": "time_series", "instant": instant, "range": not instant}
    if legend:
        t["legendFormat"] = legend
    return t


# --- components (DESIGN.md "Components") ------------------------------------------------------------------------------

def chip(text, color, filled=True):
    """A chip as HTML: white on the colour, or outlined."""
    style = (f"background:{color};color:#fff;" if filled else f"border:1px solid {color};color:{color};") + \
        "border-radius:10px;padding:1px 9px;font-size:12px;font-weight:600;white-space:nowrap"
    return f'<span style="{style}">{text}</span>'


def sql_chip(text_sql, color, filled=True):
    """chip() around an SQL expression."""
    before, after = chip("\x00", color, filled).split("\x00")
    return f"CONCAT('{before}', {text_sql}, '{after}')"


def banner(bg, head, sub, right):
    """SQL: the coloured verdict card (DESIGN.md "Verdict banner"). Every argument is an SQL expression."""
    return (f"CONCAT('<div style=\"display:flex;gap:16px;align-items:center;background:', {bg}, "
            "';color:#fff;padding:14px 18px;border-radius:8px;min-height:120px;box-sizing:border-box\">"
            "<div style=\"width:74%\"><div style=\"font-size:24px;font-weight:600\">', "
            f"{head}, '</div><div style=\"font-size:13px;margin-top:4px\">', {sub}, "
            "'</div></div><div style=\"width:26%;text-align:right;font-size:12px\">', "
            f"{right}, '</div></div>')")


# --- panels and field overrides ---------------------------------------------------------------------------------------

def thresholds(*steps):
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for c, v in steps]}


def by(name, *props):
    """A field override for the column `name`."""
    return {"matcher": {"id": "byName", "options": name}, "properties": list(props)}


def width(name, w):
    return by(name, {"id": "custom.width", "value": w})


def hide(*names):
    return [by(n, {"id": "custom.hidden", "value": True}) for n in names]


def html(*names, grow=True):
    """HTML columns (markdown cells). grow: the cell grows with its content (fixed row heights clip it) and an empty
    cell stays blank instead of showing the panel's empty text. No column filter: it would offer the raw HTML."""
    if not grow:
        return [by(n, {"id": "custom.cellOptions", "value": {"type": "markdown"}},
                   {"id": "custom.filterable", "value": False}) for n in names]
    return [by(n, {"id": "custom.cellOptions", "value": {"type": "markdown", "dynamicHeight": True}},
               {"id": "noValue", "value": " "}, {"id": "custom.filterable", "value": False}) for n in names]


def pill_col(col, colours):
    """A plain text column drawn as Grafana's pill (a comma-separated value gives one pill each), coloured per value,
    with a column filter."""
    return by(col, {"id": "custom.cellOptions", "value": {"type": "pill"}}, {"id": "custom.filterable", "value": True},
              {"id": "mappings", "value": [{"type": "value", "options": {
                  v: {"color": c, "index": i} for i, (v, c) in enumerate(colours.items())}}]})


def count_col(name, color, w=90):
    """A count in its colour from 1, plain at 0."""
    return by(name, {"id": "thresholds", "value": thresholds(("text", None), (color, 1))},
              {"id": "color", "value": {"mode": "thresholds"}},
              {"id": "custom.cellOptions", "value": {"type": "color-text"}}, {"id": "custom.width", "value": w})


def text(content):
    """A markdown text panel: the explanation at the top of every tab."""
    return {"type": "text", "title": "", "options": {"mode": "markdown", "content": content}}


# --- v2 dashboard -----------------------------------------------------------------------------------------------------

ids = itertools.count(1)
elements = {}


def query(t):
    if "sql" in t:
        return {"kind": "PanelQuery", "spec": {
            "query": {"kind": "DataQuery", "group": "__expr__", "version": "v0", "datasource": {"name": "__expr__"},
                      "spec": {"type": "sql", "expression": t["sql"]}},
            "refId": t["refId"], "hidden": False}}
    spec = {k: v for k, v in t.items() if k not in ("refId", "hide")}
    return {"kind": "PanelQuery", "spec": {
        "query": {"kind": "DataQuery", "group": "prometheus", "version": "v0", "datasource": {"name": "prometheus"},
                  "spec": spec},
        "refId": t["refId"], "hidden": t.get("hide", False)}}


def element(p):
    """Registers a classic-shape panel as a v2 element (panel-<id>) and returns its name."""
    pid = next(ids)
    name = f"panel-{pid}"
    elements[name] = {"kind": "Panel", "spec": {
        "id": pid, "title": p["title"], "description": p.get("description", ""), "links": p.get("links", []),
        "data": {"kind": "QueryGroup", "spec": {
            "queries": [query(t) for t in p.get("targets", [])],
            "transformations": [{"kind": "Transformation", "group": t["id"],
                                 "spec": {k: v for k, v in t.items() if k != "id"}}
                                for t in p.get("transformations", [])],
            "queryOptions": p.get("queryOptions", {})}},
        "vizConfig": {"kind": "VizConfig", "group": p["type"], "version": "", "spec": {
            "options": p.get("options", {}),
            "fieldConfig": p.get("fieldConfig", {"defaults": {}, "overrides": []})}}}}
    return name


def grid(items):
    """A 24-column grid of (panel, x, y, width, height)."""
    return {"kind": "GridLayout", "spec": {"items": [
        {"kind": "GridLayoutItem", "spec": {"x": x, "y": y, "width": w, "height": h,
                                            "element": {"kind": "ElementReference", "name": element(p)}}}
        for p, x, y, w, h in items]}}


def var(name, label, selector, of, current, multi):
    """A Prometheus query variable with the values of the label `of` in the series of selector; multi adds All = .*.

    An instant query, not label_values(): with the time range "now to now" Grafana asks label_values() for the last
    minute only, which is empty after a missed scrape or a restart of the exporter. An instant query looks back as
    far as Prometheus does for any query (5 minutes)."""
    q = f"query_result(count by ({of}) ({selector}))"
    spec = {"name": name, "label": label, "current": current, "hide": "dontHide", "refresh": "onTimeRangeChanged",
            "skipUrlSync": False,
            "query": {"kind": "DataQuery", "group": "prometheus", "version": "v0", "datasource": {"name": "prometheus"},
                      "spec": {"query": q, "refId": f"{name}-var"}},
            "regex": f'/{of}="([^"]*)"/', "sort": "alphabeticalAsc", "definition": q, "options": [], "multi": multi,
            "includeAll": multi, "allowCustomValue": True}
    if multi:
        spec["allValue"] = ".*"
    return {"kind": "QueryVariable", "spec": spec}
