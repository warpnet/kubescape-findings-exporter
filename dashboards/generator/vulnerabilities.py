"""Generates kubescape-vulnerabilities.json ("Vulnerabilities"), a Grafana 13 v2 dashboard with tabs.
Usage: python3 dashboards/generator/vulnerabilities.py <out.json> (or dashboards/generator/generate.sh).

Design: every panel fetches flat fact tables with hidden instant PromQL queries (each with a dummy row, so its columns
exist even when it is empty) and joins them in one SQL expression, which also writes the HTML (chips, severity boxes,
banner, funnel bars). What every tab shows and why: the Vulnerabilities entry in README.md, next to
this file. Tests: tests/vulnerabilities/ (see that README)."""
import json
import re
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import (  # noqa: E402
    AMBER, BLUE, by, elements, GREEN, grid, hide, html, NEUTRAL, pill_col, RED, SEV as SEV_ALL, sql, target, text,
    thresholds, var, width)

C = 'cluster="$cluster"'
NS = 'namespace=~"$namespace"'
WL = 'workload=~"$workload"'
URL = "/d/kubescape-vulnerabilities/vulnerabilities"
# Links between tabs keep the picked time range, or the destination silently jumps back to now.
TR = "&${__url_time_range}"

# Severity colours as Kubescape's Headlamp plugin: critical purple, high red, medium orange.
SEV = {k: SEV_ALL[k] for k in ("critical", "high", "medium")}  # no low: not exported per CVE
# Status colours (verdict, KEV, EPSS, exposed), not severities.
EXPOSURE_C = BLUE
FIX_C = GREEN
TEXT_ON = {}
EPSS_MIN = 0.1  # the HighEPSS alert's threshold

# --- PromQL fact tables ------------------------------------------------------------------------------------------------

# Digests running in the selected workloads (kube-state-metrics image_id holds the resolved digest). Deployments,
# StatefulSets and DaemonSets only, as the old dashboard. The group_left is on kube-state-metrics series, not on the
# exporter's.
WLD = (
    'max by (cluster, namespace, workload, workload_type, container, digest) (label_replace('
    f'(kube_pod_container_info{{{C}, {NS}}} or kube_pod_init_container_info{{{C}, {NS}}})'
    ' * on (cluster, namespace, pod) group_left (workload, workload_type) '
    f'namespace_workload_pod:kube_pod_owner:relabel{{{C}, {NS}, {WL}, '
    'workload_type=~"deployment|statefulset|daemonset"}, '
    '"digest", "$1", "image_id", ".*(sha256:[0-9a-f]{64}).*"))'
)
VULN_LABELS = ("image", "tag", "digest", "cve", "severity", "package", "version", "fixed_version", "fix_state")
REL_LABELS = ("namespace", "workload", "kind", "container", "digest", "cve", "package", "version")
# The loaded CVEs already joined with their image series (severity, fix, image): a recording rule of the chart
# (chart/files/rules.yaml). Grafana SQL expressions take at most 100,000 input cells; joining the two
# fact tables in SQL pulled every image CVE into each panel (about 140,000 cells per panel, 2026-11-20).
RV_METRIC = "kubescape:workload_vulnerability_relevant:joined"
RV_LABELS = ("namespace", "workload", "container", "digest", "cve", "package", "version", "image", "tag", "severity",
             "fixed_version", "fix_state")
FIXED_LABELS = ("image", "tag", "digest", "cve", "severity", "package", "version", "fixed_version")
FINDING_LABELS = ("namespace", "workload", "container", "cve", "severity", "fixable", "kev", "exposed", "epss_high",
                  "priority")


def _vars_are(values):
    """PromQL: one series when each variable has the given value (Grafana interpolates them before the query runs), no
    series otherwise; `and on () <this>` keeps or drops a whole query."""
    left = right = "vector(1)"
    for i, (var_, value) in enumerate(values):
        left = f'label_replace({left}, "v{i}", "{var_}", "", "")'
        right = f'label_replace({right}, "v{i}", "{value}", "", "")'
    return f"({left} and on ({', '.join(f'v{i}' for i in range(len(values)))}) {right})"


# Show all lists every CVE of every image (9,000 rows, close to the cell limit on their own), so the image
# CVEs are only fetched with Show all and a selection: a namespace, workload, image or CVE.
ALL_SHOWN = (f'and on () {_vars_are([("$show", "all")])} '
             f'unless on () {_vars_are([("$namespace", ".*"), ("$workload", ".*"), ("$image", ".*"), ("$cve", ".*")])}')
NEED_SELECTION = "with Show all, select a namespace, workload, image or CVE first"


def fb(expr, labels, by=None):
    """max by (labels) (expr), plus one dummy row (every label "-", value -1): SQL then always finds the table and
    all its columns. After an exporter restart two pods serve the same series; max by on the series' own labels
    removes the duplicates."""
    dummy = "vector(-1)"
    for label in labels:
        dummy = f'label_replace({dummy}, "{label}", "-", "", "")'
    return f"(max by ({', '.join(by or labels)}) ({expr})) or {dummy}"


# What the dashboard compares with (a day ago, or the Changes tab's moment B) is read over a window, not at one
# instant: a scrape gap at that moment would make everything new. 15 minutes, not longer: Prometheus reads every
# sample in the window of every series, and with an hour the comparison panels took six seconds on a real cluster
# (2027-01-01). Every comparison and the checks that there was data at that moment (AB, CAB) use this one window, so
# a longer gap reads "no data from then" and never as changes.
WINDOW = "15m"
_PN = (f"kubescape_image_vulnerability{{{C}}} unless on (cluster, digest, cve, package, version) "
       f"max_over_time(kubescape_image_vulnerability{{{C}}}[{WINDOW}] offset 24h)")
# Fact tables: refId -> (labels, PromQL). Panels pick them through with_views(); refIds differ from the SQL view names because SQL names are case-insensitive.
FACTS = {
    # CVEs of the images running in the selected workloads; only with Show all and a selection (ALL_SHOWN).
    "PV": (VULN_LABELS, f'kubescape_image_vulnerability{{{C}, image=~"$image", cve=~"$cve", severity=~"$severity"}} '
                       f'and on (cluster, digest) {WLD} {ALL_SHOWN}'),
    # The same, reduced to what the "all" counts need (severity bars, funnel, loaded of all): always fetched.
    "PVA": (("digest", "cve", "severity", "fix_state"),
            f'kubescape_image_vulnerability{{{C}, image=~"$image", cve=~"$cve", severity=~"$severity"}} '
            f'and on (cluster, digest) {WLD}'),
    # CVEs with a fixed version, for the upgrade tables and the fix target: always fetched.
    "PVF": (FIXED_LABELS, f'kubescape_image_vulnerability{{{C}, image=~"$image", cve=~"$cve", severity=~"$severity", '
                          f'fix_state="fixed"}} and on (cluster, digest) {WLD}'),
    # Loaded CVEs with severity, fix and image (RV_METRIC), for the digest each container runs now.
    "PRV": (RV_LABELS, f'{RV_METRIC}{{{C}, {NS}, {WL}, image=~"$image", cve=~"$cve", severity=~"$severity"}} '
                       f'and on (cluster, namespace, workload, container, digest) {WLD}'),
    # Loaded (relevant) CVEs of the selected workload containers, for the digest each container runs now: storage keeps
    # the scan of an earlier image of the same container for a while.
    "PR": (REL_LABELS, f'kubescape_workload_vulnerability_relevant{{{C}, {NS}, {WL}, cve=~"$cve"}} '
                      f'and on (cluster, digest) kubescape_image_info{{{C}, image=~"$image"}} '
                      f'and on (cluster, namespace, workload, container, digest) {WLD}'),
    # The exporter's findings: a loaded CVE of a running container with what decides its urgency, as the alerts
    # select it. One definition of "counts", "exploitable" and "exposed" for the alerts and the panels that mirror
    # them. The finding has no image label, hence the join for the Image filter.
    "PF": (FINDING_LABELS, f'kubescape_workload_finding{{{C}, {NS}, {WL}, cve=~"$cve", severity=~"$severity"}} '
                           f'and on (cluster, digest) kubescape_image_info{{{C}, image=~"$image"}}'),
    # Workload containers and their digests.
    "PW": (("namespace", "workload", "workload_type", "container", "digest"), WLD),
    # Init containers of the selected workloads: they run briefly at start, so nothing of their image is loaded.
    "PIC": (("namespace", "workload", "container"),
            f'kube_pod_init_container_info{{{C}, {NS}}} * on (cluster, namespace, pod) group_left (workload) '
            f'namespace_workload_pod:kube_pod_owner:relabel{{{C}, {NS}, {WL}, '
            'workload_type=~"deployment|statefulset|daemonset"}'),
    # Image of each digest.
    "PI": (("image", "tag", "digest"), f'kubescape_image_info{{{C}, image=~"$image"}}'),
    "PE": (("cve",), f"kubescape_cve_epss_score{{{C}}}"),
    "PK": (("cve", "ransomware", "source"), f"kubescape_cve_kev{{{C}}}"),
    # When the CVE was published and when the exporter first saw a fix for it: the series fill in as the exporter
    # looks the dates up, the second one only exists with its cache volume.
    "PP": (("cve",), f"kubescape_cve_published_timestamp_seconds{{{C}}}"),
    "PFS": (("cve",), f"kubescape_cve_fix_seen_timestamp_seconds{{{C}}}"),
    # The SLA deadline of a finding (the value); only with SLA terms set on the exporter. No image filter: the
    # deadline belongs to the workload's finding, as the alert on it.
    "PD": (("namespace", "workload", "container", "cve", "sla"),
           f'kubescape_workload_finding_due_timestamp_seconds{{{C}, {NS}, {WL}, cve=~"$cve"}}'),
    # The moment the term of that deadline counts from; which moment follows the exporter's --sla-from.
    "PDS": (("namespace", "workload", "container", "cve"),
            f'kubescape_workload_finding_sla_start_timestamp_seconds{{{C}, {NS}, {WL}, cve=~"$cve"}}'),
    "PX": (("namespace", "workload", "via", "gateway", "hostname", "access"),
          f"kubescape_workload_exposure_info{{{C}, {NS}, {WL}}}"),
    # Vulnerability alerts as Alertmanager sees them (for and keep_firing_for included): firing (view al) and pending
    # (view alp: their condition holds but for: 1h has not passed, e.g. the first hour after a new finding).
    "PAL": (("alertname", "alertstate", "severity", "namespace", "workload", "container"),
           f'ALERTS{{alertstate=~"firing|pending", {C}, alertname=~"VulnerabilityRelevant.*", {NS}, {WL}}}'),
    # Health alerts that make the data untrustworthy or the exploit data old. feed: the exporter also downloads posture
    # feeds (frameworks, sections); only a stale EPSS, KEV or EUVD feed makes the exploit data old.
    "PH": (("alertname", "feed"), f'ALERTS{{alertstate="firing", {C}, alertname=~"KubescapeCveExporterFailing|'
                          'KubescapeDailyScanMissing|KubescapeCveFeedStale|KubescapeCveFeedDataOld"}'),
    # CVE series that did not exist 24h ago ("new").
    # The baseline is a window a day ago (WINDOW), not one instant: a scrape gap 24h ago would mark every CVE new.
    # Only for the rows a panel can show: loaded ones, and with Show all and a selection every one (on a new cluster
    # every CVE is new: 9,000 rows, 2026-11-20).
    "PN": (("digest", "cve", "package", "version"),
          f"(({_PN}) and on (cluster, digest, cve, package, version) kubescape_workload_vulnerability_relevant{{{C}}}) "
          f"or (({_PN}) {ALL_SHOWN})"),
    # Running containers whose image has no Kubescape scan at all (no kubescape_image_info for the digest): the
    # dashboard would otherwise silently leave them out (13 of 60 digests on 2026-11-13, kube-system mostly).
    "PU": (("namespace", "workload", "container", "image"),
          WLD.replace("workload_type, container, digest)", "workload_type, container, image, digest)")
          + f" unless on (cluster, digest) kubescape_image_info{{{C}}}"),
    # Fleet-wide (every cluster, deliberately no $cluster filter) for the All clusters panel: the verdict alerts and
    # the exporter's last success per cluster (a cluster without alerts must still get a row).
    "PALC": (("cluster", "alertname", "alertstate", "severity", "namespace", "workload"),
             'ALERTS{alertstate=~"firing|pending", cluster=~".+", '
             'alertname=~"VulnerabilityRelevant.*|KubescapeCveExporterFailing|KubescapeDailyScanMissing"}'),
    "PCL": (("cluster",), 'time() - max by (cluster) '
                          '(kubescape_cve_exporter_last_success_timestamp_seconds{cluster=~".+"})'),
}
# PRV without the image, CVE and severity filters (see with_views(unfiltered=True)).
FACTS["PRV0"] = (RV_LABELS, f"{RV_METRIC}{{{C}, {NS}, {WL}}} and on (cluster, namespace, workload, container, digest) "
                            f"{WLD}")
FACTS["PF0"] = (FINDING_LABELS, f"kubescape_workload_finding{{{C}, {NS}, {WL}}}")


def hidden(ref):
    labels, expr = FACTS[ref]
    return {"refId": ref, "expr": fb(expr, labels), "format": "table", "instant": True, "range": False,
            "hide": True}


def facts(*refs):
    return [hidden(r) for r in refs]


def scalar(ref, expr):
    """A hidden single-value table query with a fallback of -1 (no data)."""
    return {"refId": ref, "expr": f"({expr}) or vector(-1)", "format": "table", "instant": True, "range": False,
            "hide": True}


# --- SQL building blocks -----------------------------------------------------------------------------------------------

def lit(s):
    return "'" + s.replace("'", "''") + "'"


# Views over the fact tables without their dummy rows; prepend with WITH ... to a panel's SELECT.
VIEWS = {
    "v": "SELECT image, COALESCE(tag, '') AS tag, digest, cve, severity, package, version, "
         "COALESCE(fixed_version, '') AS fixed_version, COALESCE(fix_state, '') AS fix_state FROM PV "
         "WHERE __value__ >= 0",
    "va": "SELECT digest, cve, severity, fix_state FROM PVA WHERE __value__ >= 0",
    "vf": "SELECT image, COALESCE(tag, '') AS tag, digest, cve, severity, package, version, fixed_version FROM PVF "
          "WHERE __value__ >= 0",
    "w": "SELECT namespace, workload, workload_type, container, digest FROM PW WHERE __value__ >= 0",
    "i": "SELECT image, COALESCE(tag, '') AS tag, digest FROM PI WHERE __value__ >= 0",
    "e": "SELECT cve, __value__ AS epss FROM PE WHERE __value__ >= 0",
    # kx: which lists have the CVE, as a sum that also sorts: 4 CISA knows ransomware campaigns use it, 2 on CISA's
    # KEV catalog, 1 on ENISA's exploited list. An exporter from before the source label reads as CISA.
    "k": "SELECT cve, MAX(CASE WHEN LOWER(COALESCE(ransomware, '')) = 'known' THEN 4 ELSE 0 END) "
         "+ MAX(CASE WHEN COALESCE(source, 'cisa') LIKE '%cisa%' THEN 2 ELSE 0 END) "
         "+ MAX(CASE WHEN source LIKE '%enisa%' THEN 1 ELSE 0 END) AS kx FROM PK "
         "WHERE __value__ >= 0 GROUP BY cve",
    "pub": "SELECT cve, __value__ AS published FROM PP WHERE __value__ >= 0",
    "fxs": "SELECT cve, __value__ AS seen FROM PFS WHERE __value__ >= 0",
    # One deadline per container and CVE: during a rollout two digests have the finding, the earliest counts.
    # sla: the term that set it. ponytail: two digests with different terms show the first name, not the
    # earliest deadline's.
    "due": "SELECT namespace, workload, container, cve, MIN(__value__) AS due_at, MIN(sla) AS sla FROM PD "
           "WHERE __value__ >= 0 GROUP BY namespace, workload, container, cve",
    # As due: the earliest per container and CVE.
    "dst": "SELECT namespace, workload, container, cve, MIN(__value__) AS start_at FROM PDS "
           "WHERE __value__ >= 0 GROUP BY namespace, workload, container, cve",
    "x": "SELECT namespace, workload, via, gateway, COALESCE(hostname, '') AS hostname, access FROM PX "
         "WHERE __value__ >= 0",
    "al": "SELECT alertname, severity, namespace, workload, container FROM PAL WHERE __value__ >= 0 "
          "AND alertstate = 'firing'",
    "alp": "SELECT alertname, severity, namespace, workload, container FROM PAL WHERE __value__ >= 0 "
           "AND alertstate = 'pending'",
    "h": "SELECT alertname, COALESCE(feed, '') AS feed FROM PH WHERE __value__ >= 0",
    "n": "SELECT digest, cve, package, version FROM PN WHERE __value__ >= 0",
    "ini": "SELECT DISTINCT namespace, workload, container FROM PIC WHERE __value__ >= 0",
    "u": "SELECT DISTINCT namespace, workload, container, image FROM PU WHERE __value__ >= 0",
    # Loaded CVEs with the image's severity and fix (the recording rule RV_METRIC joined them).
    # One row per container and CVE: during a rollout two digests have the same CVE, the more urgent one counts.
    # prio is the exporter's priority (1 most urgent, 7 nothing that alerts); xpl: on KEV or an EPSS at the alert's
    # threshold.
    "f": "SELECT namespace, workload, container, cve, "
         "MAX(CASE severity WHEN 'critical' THEN 3 WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END) AS sevr, "
         "MAX(CASE WHEN fixable = 'true' THEN 1 ELSE 0 END) AS fix, MAX(CASE WHEN kev = 'true' THEN 1 ELSE 0 END) AS kev, "
         "MAX(CASE WHEN exposed = 'true' THEN 1 ELSE 0 END) AS exp, "
         "MAX(CASE WHEN kev = 'true' OR epss_high = 'true' THEN 1 ELSE 0 END) AS xpl, "
         "MIN(CAST(priority AS SIGNED)) AS prio FROM PF WHERE __value__ >= 0 "
         "GROUP BY namespace, workload, container, cve",
    "rv": "SELECT namespace, workload, container, digest, cve, package, version, image, COALESCE(tag, '') AS tag, "
          "severity, COALESCE(fixed_version, '') AS fixed_version, COALESCE(fix_state, '') AS fix_state FROM PRV "
          "WHERE __value__ >= 0",
}
VIEW_FACT = {"v": "PV", "va": "PVA", "vf": "PVF", "rv": "PRV", "f": "PF", "w": "PW", "i": "PI", "e": "PE", "k": "PK", "x": "PX",
             "al": "PAL", "alp": "PAL", "h": "PH", "n": "PN", "ini": "PIC", "u": "PU", "pub": "PP", "fxs": "PFS",
             "due": "PD", "dst": "PDS"}
VIEW_DEPS = {}


# Variants of PRV and PF without the image, CVE and severity filters, for panels driven by the alerts.
UNFILTERED = {"PRV": "PRV0", "PF": "PF0"}


# Columns that may be missing on a series (Prometheus drops empty labels).
_NULLABLE = {"tag", "fixed_version", "fix_state"}


def with_views(*names, unfiltered=False, cols=None, fixed=False):
    """WITH clause for the given views (dependencies first) and the fact queries they need. unfiltered swaps PRV for
    its variant without the image, CVE and severity filters. cols ({view: columns}) fetches only those columns of a
    fact (max by over them): every column costs a cell per row against the SQL expression's input limit, and rows
    that differ only in a dropped column collapse into one. fixed: rv holds only CVEs with a fixed version."""
    cols = cols or {}
    order = []
    for n in names:
        for d in VIEW_DEPS.get(n, []) + [n]:
            if d not in order:
                order.append(d)
    defs, targets = [], []
    for n in order:
        v = VIEWS[n]
        ref = VIEW_FACT.get(n)
        if unfiltered:
            for a, b in UNFILTERED.items():
                v = v.replace(f"FROM {a} ", f"FROM {b} ")
            ref = UNFILTERED.get(ref, ref)
        if n in cols:
            v = (f"SELECT {', '.join(f'COALESCE({c}, {chr(39) * 2}) AS {c}' if c in _NULLABLE else c for c in cols[n])}"
                 f" FROM {ref} WHERE __value__ >= 0")
        defs.append(f"{n} AS ({v})")
        if ref and all(t["refId"] != ref for t in targets):
            labels, expr = FACTS[ref]
            if n == "rv" and fixed:
                expr = expr.replace(f"{RV_METRIC}{{", f'{RV_METRIC}{{fix_state="fixed", ', 1)
            targets.append({"refId": ref, "expr": fb(expr, cols.get(n, labels)), "format": "table",
                            "instant": True, "range": False, "hide": True})
    return "WITH " + ",\n".join(defs) + "\n", targets


def sev_rank(col):
    return f"CASE {col} WHEN 'critical' THEN 3 WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END"


DATE = "time:DD-MM-YYYY"  # a Grafana unit: a time in milliseconds as day-month-year
CHIP = "border-radius:10px;padding:1px 9px;font-size:12px;font-weight:600;margin-right:4px"


# The sanitizer drops white-space:nowrap, so chip text uses non-breaking spaces to stay on one line.
def chip(text, color):
    """A static chip as an SQL literal."""
    text = text.replace(" ", "&nbsp;")
    return lit(f'<span style="background:{color};color:{TEXT_ON.get(color, "#fff")};{CHIP}">{text}</span>')


def kev_chip(kx_sql):
    """SQL for the chip of an exploited CVE, from the k view's kx: the list that has it (KEV for CISA's catalog, EUVD
    for ENISA's list), and "ransomware" when CISA knows ransomware campaigns use it. Without a list (0: the alert
    says KEV and the CVE is not in view) it reads KEV."""
    texts = {7: "KEV · EUVD · ransomware", 6: "KEV · ransomware", 3: "KEV · EUVD", 1: "EUVD"}
    return (f"CASE {kx_sql} " + " ".join(f"WHEN {n} THEN {chip(x, RED)}" for n, x in texts.items())
            + f" ELSE {chip('KEV', RED)} END")


def chip_sql(text_sql, color):
    """A chip whose text is an SQL expression."""
    return (f"CONCAT('<span style=\"background:{color};color:{TEXT_ON.get(color, '#fff')};{CHIP}\">', "
            f"REPLACE({text_sql}, ' ', '&nbsp;'), '</span>')")


# Tinted backgrounds for the "all" bar: the severity colour at 20% opacity.
SEV_TINT = {k: v + "33" for k, v in SEV.items()}


def sev_bar(c_sql, h_sql, m_sql, solid=True):
    """Critical, high and medium counts as one segmented bar: solid blocks for loaded CVEs, tinted blocks
    with coloured numbers for all CVEs; "-" for none."""
    parts = []
    for i, (sev, n) in enumerate((("critical", c_sql), ("high", h_sql), ("medium", m_sql))):
        radius = ["4px 0 0 4px", "0", "0 4px 4px 0"][i]
        bg, fg = (SEV[sev], "#fff") if solid else (SEV_TINT[sev], SEV[sev])
        style = (f"display:inline-block;min-width:34px;text-align:center;padding:2px 6px;font-size:12px;"
                 f"font-weight:600;border-radius:{radius}")
        # The shared style once per segment, not once per branch: SQL expressions are limited to 10000 characters.
        parts.append(f"'<span style=\"{style};background:', CASE WHEN {n} > 0 THEN '{bg};color:{fg}\">' ELSE "
                     f"'{NEUTRAL}33;color:{NEUTRAL}\">' END, CASE WHEN {n} > 0 THEN {n} ELSE '-' END, '</span>'")
    return "CONCAT('<span style=\"display:inline-flex\">', " + ", ".join(parts) + ", '</span>')"


def pct(x_sql):
    """A 0-1 value as a whole percentage string."""
    return f"CONCAT(CAST(FLOOR({x_sql} * 100 + 0.5) AS SIGNED), '%')"


def tiles(*specs):
    """SQL (inside a CONCAT) for a row of big-number tiles. specs: (color, n_sql, label, of_sql or None). The number is
    in its colour only above zero and grey at zero, so an empty selection does not look like an alarm. A label may
    splice in SQL with ', expr, '."""
    out = []
    for color, n, label, of in specs:
        of_part = (f", '<span style=\"font-size:15px;font-weight:400;color:{NEUTRAL}\">&nbsp;/&nbsp;', {of}, "
                   "'</span>'") if of else ""
        out.append(f"'<div style=\"width:{100 // len(specs)}%;padding:6px 12px\"><div style=\"font-size:30px;font-weight:600;color:', "
                   f"CASE WHEN {n} > 0 THEN '{color}' ELSE '{NEUTRAL}' END, '\">', {n}{of_part}, "
                   f"'</div><div style=\"font-size:13px\">{label}</div></div>'")
    return "'<div style=\"display:flex\">', " + ", ".join(out) + ", '</div>'"


# 1 when the image CVEs (PV) were fetched or Show is loaded, -1 when Show all lacks a selection.
# max: without it the labels of _vars_are keep the fallback vector(-1) of scalar() as a second row.
PV_SHOWN = scalar("PVOK", f"max(vector(1) {ALL_SHOWN} or on () {_vars_are([('$show', 'relevant')])})")


def needs_selection(html_sql):
    """SQL: html_sql, or a notice when Show all has no selection (the tiles would otherwise read 0)."""
    return (f"CASE WHEN (SELECT __value__ FROM PVOK) < 0 THEN '<div style=\"padding:6px 12px;color:{NEUTRAL}\">"
            f"{NEED_SELECTION[0].upper() + NEED_SELECTION[1:]}.</div>' ELSE {html_sql} END")


def show_union(rel_sql, all_sql):
    """The `show` switch: the relevant or the all variant of the same rows (both read the same fact tables)."""
    return (f"SELECT * FROM ({rel_sql}) AS rel_rows WHERE '$show' = 'relevant' "
            f"UNION ALL SELECT * FROM ({all_sql}) AS all_rows WHERE '$show' = 'all'")


def tab_link(tab, **vars_sql):
    """SQL for a dashboard URL that opens `tab` (dtab=<slug>), keeps cluster and show, and sets the given variables
    from SQL expressions (show too, if given). Variables not given keep their current values."""
    slug = tab.lower().replace(" ", "-")
    keep = [v for v in ("namespace", "workload", "image", "cve", "severity") if v not in vars_sql]
    base = f"{URL}?dtab={slug}{TR}&var-cluster=$cluster" + ("" if "show" in vars_sql else "&var-show=$show") + \
        "".join(f"&${{{v}:queryparam}}" for v in keep)
    parts = [lit(base)]
    for k, v in vars_sql.items():
        parts += [lit(f"&var-{k}="), v]
    return "CONCAT(" + ", ".join(parts) + ")"


def a(href_sql, text_sql):
    return f"CONCAT('<a href=\"', {href_sql}, '\">', {text_sql}, '</a>')"


IMAGE_REF = ("CASE WHEN {t}.tag IN ('', '-') THEN CONCAT({t}.image, '@', SUBSTRING({t}.digest, 8, 12)) "
             "ELSE CONCAT({t}.image, ':', {t}.tag) END")


def image_ref(t):
    return IMAGE_REF.format(t=t)


def short_image_ref(t):
    """image:tag without the registry and path (app:v0.1.1), for narrow columns."""
    return IMAGE_REF.format(t=t).replace(f"{t}.image,", f"SUBSTRING_INDEX({t}.image, '/', -1),")


# --- panels (classic panel shape, converted to v2 elements by element()) -----------------------------------------------


def fld(name):
    """A data link reference to a field of the clicked row."""
    return '${__data.fields["' + name + '"]}'


def dlink(col, tab, **vars_):
    """A Grafana data link on a plain text column: opens `tab` (dtab=<slug>) with the given variables set from the
    row, keeping cluster, show, severity and the variables not given (no time range: no panel uses it). Plain text keeps the column
    filter and sorting usable (an HTML link would show its markup there)."""
    slug = tab.lower().replace(" ", "-")
    keep = [v for v in ("namespace", "workload", "image", "cve") if v not in vars_]
    url = (f"{URL}?dtab={slug}{TR}&var-cluster=${{cluster}}&${{show:queryparam}}&${{severity:queryparam}}"
           + "".join(f"&${{{v}:queryparam}}" for v in keep) + "".join(f"&var-{k}={v}" for k, v in vars_.items()))
    return by(col, {"id": "links", "value": [{"title": f"Open on the {tab} tab", "url": url}]})


def text_cols(*names):
    """Text that looks like a number ("6.0") would otherwise be formatted with the panel's 0 decimals ("6")."""
    return [by(n, {"id": "unit", "value": "string"}) for n in names]


def table(title, desc, targets, overrides, no_value="Nothing to show", header=True):
    return {"type": "table", "title": title, "description": desc, "targets": targets,
            "fieldConfig": {"defaults": {"unit": "none", "decimals": 0, "noValue": no_value,
                                         "custom": {"align": "auto", "filterable": header}},
                            "overrides": overrides},
            "options": {"showHeader": header, "cellHeight": "md", "sortBy": []}}


def html_table(title, desc, views, select, html_cols, no_value, extra_overrides=(), header=True, extra_targets=()):
    w, refs = with_views(*views)
    return table(title, desc, refs + list(extra_targets) + [sql(w + select)],
                 html(*html_cols) + list(extra_overrides), no_value, header)


def stat(title, desc, targets, unit="none", steps=(("green", None),), decimals=0, color_mode="background"):
    return {"type": "stat", "title": title, "description": desc, "targets": targets,
            "fieldConfig": {"defaults": {"unit": unit, "decimals": decimals, "color": {"mode": "thresholds"},
                                         "thresholds": thresholds(*steps)}, "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "colorMode": color_mode, "graphMode": "none", "justifyMode": "center",
                        "orientation": "auto", "textMode": "value_and_name", "wideLayout": True}}


def trend(title, desc, targets):
    return {"type": "timeseries", "title": title, "description": desc, "targets": targets,
            "fieldConfig": {"defaults": {"unit": "none", "decimals": 0, "min": 0,
                                         "custom": {"lineWidth": 2, "fillOpacity": 8, "showPoints": "auto"}},
                            "overrides": []},
            "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}


# --- tabs --------------------------------------------------------------------------------------------------------------

SEP = " · "


def joined(*pieces):
    """SQL: the non-empty pieces (each `(condition, text_sql)`) joined with SEP. CONCAT_WS is not allowed in Grafana
    SQL expressions, so every piece carries the separator and the leading one is cut off."""
    parts = ", ".join(f"CASE WHEN {cond} THEN CONCAT('{SEP}', {txt}) ELSE '' END" for cond, txt in pieces)
    return f"SUBSTRING(CONCAT({parts}, ''), {len(SEP) + 1})"


def plural(n, one, many):
    return f"CASE WHEN {n} = 1 THEN CONCAT({n}, {lit(one)}) ELSE CONCAT({n}, {lit(many)}) END"


# The alerts for a loaded KEV or critical CVE behind an entry from outside the cluster, public or restricted.
EXPOSED_ALERTS = ("KEVPublic", "KEVRestricted", "CriticalPublic", "CriticalRestricted")


def alert_count(*names):
    alerts = ", ".join(lit(f"VulnerabilityRelevant{n}") for n in names)
    return f"COUNT(DISTINCT CASE WHEN alertname IN ({alerts}) THEN CONCAT(namespace, '/', workload) END)"


STALE_ALERTS = "('KubescapeCveExporterFailing', 'KubescapeDailyScanMissing')"
FRESHNESS = [
    scalar("LS", f"time() - max(kubescape_cve_exporter_last_success_timestamp_seconds{{{C}}})"),
    scalar("EP", f'max(kubescape_cve_exporter_feed_data_timestamp_seconds{{{C}, feed="epss"}})'),
    scalar("KV", f'max(kubescape_cve_exporter_feed_data_timestamp_seconds{{{C}, feed="kev"}})')]

# Workloads whose vulnerability alerts started or all stopped since yesterday. Like PN, the baseline is a window
# a day ago (WINDOW), not one instant: a scrape gap 24h ago would make every alert look new.
_ALW = f'ALERTS{{alertstate="firing", {C}, alertname=~"VulnerabilityRelevant.*", {NS}, {WL}}}'
_ALW_ANY = _ALW.replace('alertstate="firing"', 'alertstate=~"firing|pending"')
_NOW_W = f"count by (namespace, workload) ({_ALW})"
_WAS_W = f"count by (namespace, workload) (max_over_time({_ALW}[{WINDOW}] offset 24h))"
# Pending counts as "already there" on the other side: the alerts have for: 1h, so an alert that was pending a day ago
# had its condition already, and the Changes tab (which reads the data) shows no change for it (seen
# 2026-11-18: a workload pending from 18:31, firing from 19:34, read "+1 new" at 19:12 the next day).
_NOW_ANY = f"count by (namespace, workload) ({_ALW_ANY})"
_WAS_ANY = f"count by (namespace, workload) (max_over_time({_ALW_ANY}[{WINDOW}] offset 24h))"
# AB: did the exporter report a day ago? Without that baseline (a new cluster, a fresh Prometheus) every alert would
# look new, so the line stays hidden.
FACTS["PAN"] = (("namespace", "workload"), f"{_NOW_W} unless {_WAS_ANY}")
FACTS["PAR"] = (("namespace", "workload"), f"{_WAS_W} unless {_NOW_ANY}")
CHANGES = facts("PAN", "PAR") + [
    scalar("AB", "count(max_over_time("
                 f"kubescape_cve_exporter_last_success_timestamp_seconds{{{C}}}[{WINDOW}] offset 24h))")]


# The verdict's counts link to the Workloads tab with exactly those workloads selected (namespace and workload as
# multi-values; ponytail: a namespace and workload of two different rows can combine into an extra match).
WL_URL = (f"{URL}?dtab=workloads{TR}&var-cluster=$cluster&var-show=$show&${{image:queryparam}}&${{cve:queryparam}}"
          "&${severity:queryparam}")


def wl_params(cond):
    """SQL aggregate: the URL parameters selecting the namespaces and workloads of the rows matching `cond`."""
    return "".join(f"COALESCE(GROUP_CONCAT(DISTINCT CASE WHEN {cond} THEN CONCAT('&var-{v}=', {v}) END SEPARATOR ''), "
                   "'')" + (", " if v == "namespace" else "") for v in ("namespace", "workload")).join(
        ("CONCAT(", ")"))


def wl_link(text_sql, params_sql):
    """SQL: text_sql as a white underlined link to the Workloads tab with the workloads in params_sql selected."""
    return (f"CONCAT('<a style=\"color:#fff;text-decoration:underline\" href=\"', {lit(WL_URL)}, {params_sql}, "
            f"'\">', {text_sql}, '</a>')")


# Since yesterday: the counts open the Changes tab with those workloads selected.
# No change filter: the link selects the workloads, Show and the other variables apply as set.
CH_URL = f"{URL}?dtab=changes{TR}&var-cluster=$cluster&var-show=$show&var-since=1d"
NEW_LINK = wl_link("CONCAT('+', an, ' new')", "an_q").replace(lit(WL_URL), lit(CH_URL))
RES_LINK = wl_link("CONCAT(ar, ' resolved')", "ar_q").replace(lit(WL_URL), lit(CH_URL))


def changed(ref):
    """SQL CTE body: how many workloads fact `ref` holds (n) and the URL parameters selecting them (q)."""
    return f"SELECT COUNT(*) AS n, {wl_params('1 = 1')} AS q FROM {ref} WHERE __value__ >= 0"


def banner(bg_sql, head_sql, sub_sql, right_sql=None):
    """A coloured status card: big headline, sub-line, optional right-hand column (without one the text gets the full
    width: the narrow Exposure status card wrapped its headline). A minimum height keeps the Verdict and Exposure
    status cards side by side at the same height whatever their text."""
    left = "74%" if right_sql else "100%"
    right = (f"'</div></div><div style=\"width:26%;text-align:right;font-size:12px\">', {right_sql}, '</div></div>'"
             if right_sql else "'</div></div></div>'")
    return (f"CONCAT('<div style=\"display:flex;gap:16px;align-items:center;background:', {bg_sql}, "
            f"';color:#fff;padding:14px 18px;border-radius:8px;min-height:120px;box-sizing:border-box\">"
            f"<div style=\"width:{left}\"><div style=\"font-size:24px;"
            f"font-weight:600\">', {head_sql}, '</div><div style=\"font-size:13px;margin-top:4px\">', {sub_sql}, "
            f"{right})")


# The alert categories in the verdict's order and words. One GROUP BY over the alert names: six separate counts, texts
# and link parameters for firing and pending did not fit in an expression's 10000 characters.
_CATS = [("KEVPublic", "' publicly exposed with a KEV CVE'"),
         ("KEVRestricted", "' behind a restricted entry with a KEV CVE'"),
         ("CriticalPublic", "' publicly exposed with a loaded critical'"),
         ("CriticalRestricted", "' behind a restricted entry with a loaded critical'"),
         ("KEV", "CASE WHEN k = 1 THEN ' loads a KEV CVE (not exposed)' ELSE ' load a KEV CVE (not exposed)' END"),
         ("CriticalFixable", "' with a fixable critical'"), ("HighEPSS", "' with a high EPSS'"),
         ("CriticalUnfixed", "' with a critical without a fix'"), ("Overdue", "' past the SLA deadline'")]
_CAT_TEXT = "CONCAT(k, CASE a " + " ".join(f"WHEN '{a}' THEN {t}" for a, t in _CATS) + " END)"


def categories(view, p, link):
    """CTEs {p}a and {p}t: the categories of the alerts in `view` as one text ({p}txt, '' without alerts) in _CATS
    order, each "N <words>" and, with link, a link to the Workloads tab with its workloads selected. Not GROUP_CONCAT:
    it cuts its result at 1024 characters, which dropped the last linked category."""
    q = f", {wl_params('1 = 1')} AS q" if link else ""
    item = wl_link(_CAT_TEXT, "q") if link else _CAT_TEXT
    one = [f"MAX(CASE WHEN it_a = '{a}' THEN it END)" for a, _ in _CATS]
    # SUBSTRING from 22 drops the "VulnerabilityRelevant" prefix.
    return (f"{p}a AS (SELECT a AS it_a, {item} AS it FROM (SELECT SUBSTRING(alertname, 22) AS a, "
            f"COUNT(DISTINCT CONCAT(namespace, '/', workload)) AS k{q} FROM {view} GROUP BY alertname) AS g),\n"
            f"{p}t AS (SELECT {joined(*[(f'{c} IS NOT NULL', c) for c in one])} AS {p}txt FROM {p}a)")


def verdict():
    w, refs = with_views("al", "alp", "h")
    s = f"""{w}, c AS (
  SELECT COUNT(DISTINCT CASE WHEN severity IN ('critical', 'warning') THEN CONCAT(namespace, '/', workload) END) AS n,
    COALESCE(MAX(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END), 0) AS crit FROM al),
{categories("al", "f", True)},
pw AS (SELECT COUNT(DISTINCT CASE WHEN severity IN ('critical', 'warning') THEN CONCAT(namespace, '/', workload) END)
  AS pn FROM alp),
{categories("alp", "p", False)},
hh AS (SELECT COALESCE(MAX(CASE WHEN alertname IN {STALE_ALERTS} THEN 1 END), 0) AS stale,
    COALESCE(MAX(CASE WHEN alertname IN ('KubescapeCveFeedStale', 'KubescapeCveFeedDataOld')
      AND feed IN ('epss', 'kev', 'euvd') THEN 1 END), 0) AS oldfeed
  FROM h),
t AS (SELECT (SELECT __value__ FROM LS) AS ls, (SELECT __value__ FROM EP) AS ep, (SELECT __value__ FROM KV) AS kv,
    (SELECT __value__ FROM CNW) AS cnw),
nw AS ({changed("PAN")}),
rs AS ({changed("PAR")}),
d AS (SELECT nw.n AS an, nw.q AS an_q, rs.n AS ar, rs.q AS ar_q, (SELECT __value__ FROM AB) AS ab FROM nw, rs),
v AS (SELECT c.*, ft.ftxt, pw.pn, pt.ptxt, hh.*, t.*, d.*,
    CASE WHEN hh.stale = 1 OR t.ls < 0 THEN 1 ELSE 0 END AS unknown FROM c, ft, pw, pt, hh, t, d)
SELECT {banner(
        f"CASE WHEN unknown = 1 THEN '{NEUTRAL}' WHEN crit = 1 THEN '{RED}' "
        f"WHEN n > 0 THEN '{AMBER}' WHEN pn > 0 THEN '{NEUTRAL}' ELSE '{FIX_C}' END",
        "CASE WHEN unknown = 1 THEN 'Data not current' WHEN n > 0 THEN CONCAT(CASE WHEN crit = 1 THEN 'Action needed: ' "
        f"ELSE 'Attention: ' END, {plural('n', ' workload', ' workloads')}) "
        f"WHEN pn > 0 THEN CONCAT('Pending: ', {plural('pn', ' workload', ' workloads')}) ELSE 'No action needed' END",
        "CASE WHEN unknown = 1 THEN 'kubescape-findings-exporter or the daily Kubescape scan is failing: the numbers "
        "on this dashboard and the vulnerability alerts may be outdated.' WHEN n = 0 AND pn > 0 THEN "
        "CONCAT('alerts fire after an hour if this stays: ', ptxt) ELSE ftxt END",
        # Instant queries evaluate at the end of the time range (CNW); when that is not now, say so, so a
        # screenshot of an earlier state is never taken for the current one.
        "CONCAT(CASE WHEN UNIX_TIMESTAMP() - cnw > 300 THEN CONCAT('<b>as of ', "
        "DATE_FORMAT(FROM_UNIXTIME(cnw), '%d %b %H:%i'), ' UTC</b><br>') ELSE '' END, "
        "CASE WHEN ls < 0 THEN 'no exporter data' WHEN ls < 7200 THEN CONCAT('updated ', "
        "CAST(FLOOR(ls / 60) AS SIGNED), ' min ago') ELSE CONCAT('updated ', CAST(FLOOR(ls / 3600) AS SIGNED), ' h ago') "
        "END, '<br>EPSS ', CASE WHEN ep < 0 THEN '-' ELSE DATE_FORMAT(FROM_UNIXTIME(ep), '%d %b') END, ' · KEV ', "
        "CASE WHEN kv < 0 THEN '-' ELSE DATE_FORMAT(FROM_UNIXTIME(kv), '%d %b') END, "
        "CASE WHEN oldfeed = 1 THEN '<br>exploit data is old' ELSE '' END, "
        "CASE WHEN ab > 0 AND (an > 0 OR ar > 0) THEN CONCAT('<br>since yesterday: ', "
        f"CASE WHEN an > 0 THEN {NEW_LINK} ELSE '' END, "
        "CASE WHEN an > 0 AND ar > 0 THEN ' · ' ELSE '' END, "
        f"CASE WHEN ar > 0 THEN {RES_LINK} ELSE '' END) ELSE '' END)")} AS Verdict
FROM v"""
    return table("Verdict", "The same rules as the vulnerability alerts. Red when a critical alert fires: a loaded KEV "
                 "CVE or a loaded critical in a workload that can be reached from outside the cluster. Amber for a "
                 "warning: a loaded KEV CVE that is not exposed, a loaded critical with a fix, a loaded CVE with an "
                 "EPSS of 10% or more, or a loaded CVE past its SLA deadline (only with SLA terms set on the "
                 "exporter). Grey \"Pending\" when no alert fires yet but at least one is pending: its "
                 "condition holds, and it fires after an hour (for: 1h) if that stays so, e.g. the first hour after a "
                 "new finding or a fresh install. Green only when nothing fires or is pending. Grey \"Data not "
                 "current\" when the exporter or the daily scan fails. Follows Namespace and Workload only: the alerts know no image, CVE or severity "
                 "filter. Since yesterday: workloads whose alerts started (new) or all stopped (resolved) in the "
                 "last 24 hours; hidden when nothing changed or the exporter has no data from a day ago. This "
                 "counts workloads, not CVEs: an alert also starts when a CVE gets on the KEV list or above 10% EPSS, "
                 "becomes loaded or the workload becomes exposed. Click a since yesterday count to see which CVEs "
                 "changed on the Changes tab, any other count to open the Workloads tab with those workloads "
                 "selected.", refs + FRESHNESS + CHANGES + [scalar("CNW", "vector(time())"), sql(s)],
                 html("Verdict"),
                 "No data", header=False)


def fleet():
    """The verdict of every cluster in one glance, so another cluster's red needs no cluster switching. The same rules
    as verdict(), per cluster; health alerts only make a cluster grey."""
    s = f"""WITH a AS (SELECT cluster, alertname, alertstate AS st, severity, namespace, workload FROM PALC
  WHERE __value__ >= 0),
ex AS (SELECT cluster FROM PCL WHERE __value__ >= 0),
cl AS (SELECT cluster FROM ex UNION SELECT cluster FROM a),
c AS (
  SELECT cl.cluster,
    COUNT(DISTINCT CASE WHEN a.st = 'firing' AND a.alertname LIKE 'VulnerabilityRelevant%' AND a.severity IN
      ('critical', 'warning') THEN CONCAT(a.namespace, '/', a.workload) END) AS n,
    COUNT(DISTINCT CASE WHEN a.st = 'pending' AND a.alertname LIKE 'VulnerabilityRelevant%' AND a.severity IN
      ('critical', 'warning') THEN CONCAT(a.namespace, '/', a.workload) END) AS pn,
    MAX(CASE WHEN a.st = 'firing' AND a.alertname LIKE 'VulnerabilityRelevant%' AND a.severity = 'critical' THEN 1
      ELSE 0 END) AS crit,
    MAX(CASE WHEN a.st = 'firing' AND a.alertname IN {STALE_ALERTS} THEN 1 ELSE 0 END) AS stale
  FROM cl LEFT JOIN a ON a.cluster = cl.cluster GROUP BY cl.cluster)
SELECT c.cluster AS Cluster,
  CASE WHEN c.stale = 1 OR ex.cluster IS NULL THEN {chip('data not current', NEUTRAL)}
    WHEN c.crit = 1 THEN {chip_sql("CONCAT('action needed: ', c.n)", RED)}
    WHEN c.n > 0 THEN {chip_sql("CONCAT('attention: ', c.n)", AMBER)}
    WHEN c.pn > 0 THEN {chip_sql("CONCAT('pending: ', c.pn)", NEUTRAL)}
    ELSE {chip('no action needed', FIX_C)} END AS Verdict
FROM c LEFT JOIN ex ON ex.cluster = c.cluster
ORDER BY CASE WHEN c.stale = 1 OR ex.cluster IS NULL THEN 1 WHEN c.crit = 1 THEN 3 WHEN c.n > 0 THEN 2
  WHEN c.pn > 0 THEN 1 ELSE 0 END DESC,
  c.n DESC, c.cluster"""
    # Worst first (red, amber, grey, green): with many clusters the panel scrolls, and what needs attention stays on top.
    link = (f"{URL}?dtab=overview{TR}&var-cluster={fld('Cluster')}&${{show:queryparam}}&${{severity:queryparam}}")
    return table("All clusters", "The verdict of every cluster, whatever Cluster is set to: the same colours and "
                 "numbers as the Verdict banner of that cluster (workloads with a firing alert; pending: workloads "
                 "whose alerts fire after an hour if nothing changes, when none fires yet). Click a cluster to "
                 "switch the dashboard to it.", facts("PALC", "PCL") + [sql(s)],
                 html("Verdict") + [by("Cluster", {"id": "links", "value": [
                     {"title": "Switch the dashboard to this cluster", "url": link}]})],
                 "No clusters", header=False)


SHIELD = "M12 3a12 12 0 0 0 8.5 3a12 12 0 0 1 -8.5 15a12 12 0 0 1 -8.5 -15a12 12 0 0 0 8.5 -3"


def shield(inner, color="white", size=26):
    """A white shield icon (Tabler's outline shield) for the Exposure status headline; inner: the extra path (a check
    mark when nothing is exposed, an exclamation mark when something is). An <img> with a data URI: the sanitizer
    escapes inline <svg>."""
    svg = (f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='{color}' "
           f"stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'><path d='{SHIELD}'/>"
           f"<path d='{inner}'/></svg>")
    # Fully escaped (also the quotes), so the tag can sit inside any SQL string literal.
    uri = "data:image/svg+xml," + "".join({"<": "%3C", ">": "%3E", "#": "%23", " ": "%20", "'": "%27"}.get(ch, ch)
                                          for ch in svg)
    small = size < 20
    return (f'<img src="{uri}" width="{size}" height="{size}" '
            f'style="vertical-align:{-3 if small else -4}px;margin-right:{4 if small else 8}px">')


SHIELD_OK = shield("M9 12l2 2l4 -4")
SHIELD_ALERT = shield("M12 8v4M12 16h.01")
SHIELD_OK_SMALL = shield("M9 12l2 2l4 -4", FIX_C, 16)


def exposure_card():
    w, refs = with_views("al", "alp", "h", "x")
    exposed = ", ".join(lit(f"VulnerabilityRelevant{n}") for n in EXPOSED_ALERTS)
    # The colour is that of the heaviest alert that fires, like the verdict: a user can lower an alert to a warning.
    s = f"""{w}, c AS (SELECT {alert_count(*EXPOSED_ALERTS)} AS n, (SELECT COUNT(*) FROM al
    WHERE alertname IN ({exposed}) AND severity = 'critical') AS crit, (SELECT COUNT(*) FROM al
    WHERE alertname IN ({exposed}) AND severity = 'warning') AS warn FROM al),
cp AS (SELECT {alert_count(*EXPOSED_ALERTS)} AS pn FROM alp),
m AS (SELECT COUNT(DISTINCT CONCAT(namespace, '/', workload)) AS m FROM x),
v AS (SELECT c.n, c.crit, c.warn, cp.pn, m.m, CASE WHEN (SELECT COUNT(*) FROM h WHERE alertname IN {STALE_ALERTS}) > 0
    OR (SELECT __value__ FROM LS) < 0 THEN 1 ELSE 0 END AS unknown FROM c, cp, m)
SELECT {banner(
        f"CASE WHEN unknown = 1 THEN '{NEUTRAL}' WHEN crit > 0 THEN '{RED}' WHEN warn > 0 THEN '{AMBER}' "
        f"WHEN n > 0 OR pn > 0 THEN '{NEUTRAL}' "
        f"ELSE '{FIX_C}' END",
        f"CASE WHEN unknown = 1 THEN 'Unknown' WHEN n > 0 THEN CONCAT({lit(SHIELD_ALERT + 'Exposed: ')}, "
        + plural('n', ' workload', ' workloads') + f") WHEN pn > 0 THEN CONCAT({lit(SHIELD_ALERT + 'Exposure pending: ')}, "
        + plural('pn', ' workload', ' workloads') + f") WHEN m = 0 THEN {lit(SHIELD_OK + 'Not exposed')} "
        f"ELSE {lit(SHIELD_OK + 'No exposed risk')} END",
        "CASE WHEN unknown = 1 THEN 'the data is not current' WHEN n > 0 THEN "
        "'a loaded critical or KEV CVE can be reached from outside the cluster' WHEN pn > 0 THEN "
        "'a loaded critical or KEV CVE can be reached from outside the cluster; the alert fires after an hour if this "
        "stays' WHEN m = 0 THEN "
        "'no exposed workloads' ELSE CONCAT('no loaded critical or KEV CVE behind any of the ', "
        + plural('m', ' exposed workload', ' exposed workloads') + ") END")} AS Exposure
FROM v"""
    return table("Exposure status", "Can a loaded critical or KEV CVE be reached from outside the cluster? "
                 "\"Exposed\" when one of the ...Public or ...Restricted alerts for a KEV or a critical CVE fires "
                 "(VulnerabilityRelevantKEVPublic, ...KEVRestricted, ...CriticalPublic, ...CriticalRestricted), in "
                 "the colour of the heaviest one: red for a critical alert, amber for a warning, grey for info. Grey "
                 "\"Exposure pending\" when one of them is pending (it fires after an hour if that stays so), green "
                 "when none; "
                 "the Exposure tab has the entry points. Follows Namespace and Workload only, like the verdict.", refs + FRESHNESS[:1]
                 + [sql(s)], html("Exposure"), "No data", header=False)


EXPOSED_WL = "SELECT DISTINCT namespace, workload FROM x"
# Step 4 is exploitable AND exposed: "Exposed" alone read as the Exposure status card's count (any loaded critical or
# KEV behind an entry point), which is a different set.
STEPS = ["In running images", "Loaded at runtime", "Exploitable", "Exploitable and exposed"]


def funnel_column(i):
    """One funnel step: big number, label with reduction, a bar (critical red, high orange) as wide as its share of
    step 1, and how many have a fix. The exposed step is green at 0, with a shield only when no workload is exposed
    at all (m): otherwise the foot says how many exposed workloads it looked behind, so it cannot contradict a red
    Exposure status card."""
    n, f, c, prev = f"n{i}", f"f{i}", f"c{i}", f"n{i - 1}" if i > 1 else None
    reduction = ("''" if prev is None else
                 f"CASE WHEN {prev} = 0 OR {prev} = {n} OR {n} = 0 THEN '' ELSE CONCAT(' <span style=\"color:#8E8E8E\">−', "
                 f"CAST(FLOOR(({prev} - {n}) * 100 / {prev} + 0.5) AS SIGNED), '%</span>') END")
    color = (f"CASE WHEN {n} = 0 THEN '{FIX_C}' ELSE '{RED}' END" if i == 4 else "'inherit'")
    bar = (f"CASE WHEN {n} = 0 THEN '' ELSE CONCAT('<div style=\"display:flex;height:12px;margin-top:8px;width:', "
           f"CASE WHEN {n} * 100 < n1 * 2 THEN 2 ELSE FLOOR({n} * 100 / n1) END, '%\"><div style=\"height:12px;"
           f"background:{SEV['critical']};width:', FLOOR({c} * 100 / {n}), '%\"></div><div style=\"height:12px;"
           f"background:{SEV['high']};width:', 100 - FLOOR({c} * 100 / {n}), '%\"></div></div>') END")
    foot = (f"CASE WHEN {n} = 0 AND m = 0 THEN '<div style=\"color:{FIX_C};margin-top:8px\">{SHIELD_OK_SMALL}"
            "nothing reachable: no "
            f"exposed workloads</div>' WHEN {n} = 0 THEN CONCAT('<div style=\"font-size:12px;color:#8E8E8E;"
            f"margin-top:6px\">none behind the ', {plural('m', ' exposed workload', ' exposed workloads')}, '</div>') "
            f"ELSE CONCAT('<div style=\"font-size:12px;color:#8E8E8E;margin-top:6px\">', {c}, ' critical · ', "
            f"{n} - {c}, ' high · ', {f}, ' with a fix</div>') END" if i == 4 else
            f"CONCAT('<div style=\"font-size:12px;color:#8E8E8E;margin-top:6px\">', {c}, ' critical · ', {n} - {c}, "
            f"' high · ', {f}, ' with a fix</div>')")
    show = "all" if i == 1 else "relevant"
    # The funnel counts critical and high only, so its links set the Severity filter to those two (two URL values).
    link = tab_link("CVEs", show=lit(show), severity=lit("critical&var-severity=high"))
    return (f"CONCAT('<div style=\"width:25%;padding-right:20px\"><div style=\"font-size:32px;font-weight:600;color:', "
            f"{color}, '\">', {n}, '</div><div style=\"font-size:13px\">', "
            f"{a(link, lit(STEPS[i - 1]))}, {reduction}, '</div>', {bar}, {foot}, '</div>')")


def funnel():
    w, refs = with_views("f", "va", "x", cols={"va": ("cve", "severity", "fix_state")})
    # Aggregates over two derived tables, not scalar subqueries: Grafana's SQL engine fails on many of those.
    s = f"""{w}, cf AS (
  SELECT cve, MAX({sev_rank('severity')}) AS sevr, MAX(CASE WHEN fix_state = 'fixed' THEN 1 ELSE 0 END) AS fix_all
  FROM va WHERE severity IN ('critical', 'high') GROUP BY cve),
rf AS (SELECT cve, MAX(sevr) AS sevr, MAX(fix) AS fix, MAX(exp) AS exp, MAX(xpl) AS xpl FROM f WHERE sevr >= 2
  GROUP BY cve),
a1 AS (SELECT COUNT(*) AS n1, COALESCE(SUM(fix_all), 0) AS f1, COALESCE(SUM(CASE WHEN sevr = 3 THEN 1 ELSE 0 END), 0)
    AS c1 FROM cf),
a2 AS (SELECT COUNT(*) AS n2, COALESCE(SUM(fix), 0) AS f2, COALESCE(SUM(CASE WHEN sevr = 3 THEN 1 ELSE 0 END), 0) AS c2,
    COALESCE(SUM(xpl), 0) AS n3, COALESCE(SUM(xpl * fix), 0) AS f3,
    COALESCE(SUM(CASE WHEN sevr = 3 THEN xpl ELSE 0 END), 0) AS c3,
    COALESCE(SUM(xpl * exp), 0) AS n4, COALESCE(SUM(xpl * exp * fix), 0) AS f4,
    COALESCE(SUM(CASE WHEN sevr = 3 THEN xpl * exp ELSE 0 END), 0) AS c4 FROM rf),
xm AS (SELECT COUNT(*) AS m FROM ({EXPOSED_WL}) AS xw),
s AS (SELECT a1.*, a2.*, xm.m FROM a1, a2, xm)
SELECT s.*, CONCAT('<div style="display:flex">', {', '.join(funnel_column(i) for i in range(1, 5))}, '</div>') AS Funnel
FROM s"""
    return table("Funnel", "Unique critical and high CVEs, from everything in the running images to what is loaded, "
                 "exploitable (on CISA's KEV catalog or ENISA's exploited list, or an EPSS of 10% or more) and "
                 "exploitable in a workload that can "
                 "be reached from outside the cluster. Each step is part of the one before. The bar is as wide as the "
                 "step's share of the first: purple critical, red high. Click a step to list its CVEs (the list "
                 "cannot be filtered to exploitable or exposed, it is sorted that way). The Exposure status card "
                 "counts something else: workloads with any loaded critical or KEV CVE behind an entry point.",
                 refs + [sql(s)],
                 html("Funnel") + hide("m", *[f"{p}{i}" for p in "nfc" for i in range(1, 5)]), "No CVEs", header=False)


def top_namespaces():
    w, refs = with_views("rv", cols={"rv": ("namespace", "workload", "cve", "severity")})
    s = f"""{w}, t AS (SELECT namespace, COUNT(DISTINCT CASE WHEN severity = 'critical' THEN cve END) AS c,
    COUNT(DISTINCT CASE WHEN severity = 'high' THEN cve END) AS h,
    COUNT(DISTINCT CASE WHEN severity = 'medium' THEN cve END) AS m, COUNT(DISTINCT workload) AS wl
  FROM rv GROUP BY namespace),
tot AS (SELECT SUM(c + h + m) AS n FROM t)
SELECT t.namespace AS Namespace,
  {sev_bar("t.c", "t.h", "t.m")} AS Loaded,
  CONCAT('<div style="display:flex;gap:8px;align-items:center"><div style="height:10px;border-radius:3px;'
    'background:{NEUTRAL};width:', CASE WHEN tot.n = 0 THEN 0 ELSE FLOOR((t.c + t.h + t.m) * 70 / tot.n) END,
    '%"></div><span>', CASE WHEN tot.n = 0 THEN 0 ELSE CAST(FLOOR((t.c + t.h + t.m) * 100 / tot.n + 0.5) AS SIGNED) END,
    '%</span></div>') AS Share
FROM t, tot WHERE t.c + t.h > 0 ORDER BY t.c DESC, t.h DESC, t.namespace LIMIT 8"""
    return table("Top namespaces", "Namespaces by unique loaded critical and high CVEs (purple critical, red high, "
                 "orange medium). Share: the namespace's loaded critical, high and medium CVEs as part of the total "
                 "over all namespaces (a CVE loaded in two namespaces counts in both). Click a namespace to see its "
                 "workloads.", refs + [sql(s)], html("Loaded", "Share") + [width("Loaded", 150),
                                         dlink("Namespace", "Workloads", namespace=fld("Namespace"), workload="$__all")],
                 "No loaded critical or high CVEs")


def most_widespread():
    w, refs = with_views("rv", "e", "k", cols={"rv": ("namespace", "workload", "cve", "severity")})
    s = f"""{w}, t AS (SELECT rv.cve, COUNT(DISTINCT CONCAT(rv.namespace, '/', rv.workload)) AS n,
    MAX({sev_rank('rv.severity')}) AS sevr, MAX(CASE WHEN k.cve IS NULL THEN 0 ELSE 1 END) AS kev,
    MAX(COALESCE(e.epss, -1)) AS epss
  FROM rv LEFT JOIN k ON k.cve = rv.cve LEFT JOIN e ON e.cve = rv.cve
  WHERE rv.severity IN ('critical', 'high') GROUP BY rv.cve)
SELECT CASE t.sevr WHEN 3 THEN 'critical' ELSE 'high' END AS Severity, t.cve AS CVE, t.n AS Workloads
FROM t ORDER BY t.n DESC, t.kev DESC, t.epss DESC, t.sevr DESC, t.cve LIMIT 8"""
    return table("Most widespread", "Loaded critical and high CVEs by the number of workloads that load them: one fix "
                 "here helps the most workloads. Ties: exploited first. Click a CVE for its details.", refs + [sql(s)],
                 [sev_pill("Severity"), width("Workloads", 100), dlink("CVE", "CVEs", cve=fld("CVE"))],
                 "No loaded critical or high CVEs")


def changed_today():
    """The alert-relevant rows of the Changes tab since yesterday (fixed at 1d, like the verdict's line), so the
    verdict's "+N new" and this list always tell the same story."""
    # Fixed at loaded, like the alerts it mirrors.
    w, refs = change_rows("'1d'", True)
    # The UNION sits in a CTE: at the top level Grafana takes ch for a query refId ("table not found").
    s = f"""{w}, m AS (SELECT (SELECT __value__ FROM CAB) AS ab, (SELECT __value__ FROM CNW) - 86400 AS bt),
o AS (SELECT CASE ch.sevr WHEN 3 THEN 'critical' WHEN 2 THEN 'high' WHEN 1 THEN 'medium' ELSE '' END AS Severity,
  CONCAT(ch.namespace, '/', ch.workload) AS Workload, ch.namespace AS ns, ch.workload AS wl, ch.cve AS CVE,
  {reason_text("ch")} AS Reason, ch.alert AS a, ch.grp AS g, ch.sevr AS sv,
  CASE WHEN ch.kind = 'exposure' THEN ch.why ELSE 0 END AS xw
FROM ch
UNION ALL SELECT '', '', '', '', '', CONCAT('No data from ', DATE_FORMAT(FROM_UNIXTIME(m.bt), '%d %b %H:%i'),
  ' UTC: nothing to compare with'), 2, 0, 0, 0 FROM m WHERE m.ab < 0)
SELECT * FROM o ORDER BY a DESC, g, sv DESC, xw, Workload, CVE LIMIT 8"""
    p = table("Changed since yesterday", "Changes since yesterday that can start or stop a vulnerability alert: a "
              "loaded critical, KEV or EPSS ≥ 10% CVE that became loaded, exploitable or fixable or went away, and "
              "exposure changes of workloads with one. The same rows as the verdict's since yesterday line; the panel "
              "link opens every change on the Changes tab.", refs + [sql(s)],
              # Narrow columns in this 8-wide panel, so the reason chips get the rest and wrap.
              [pill_col("Reason", reason_colours())] + hide("ns", "wl", "a", "g", "sv", "xw") + [sev_pill("Severity"), width("Severity", 80)]
              + [width("Workload", 140), width("CVE", 135)]
              + [by(c, {"id": "noValue", "value": " "}) for c in ("Severity", "CVE")]
              + [dlink("Workload", "Workloads", namespace=fld("ns"), workload=fld("wl")),
                 dlink("CVE", "CVEs", cve=fld("CVE"))], "Nothing changed since yesterday")
    p["links"] = [{"title": "Open the Changes tab", "targetBlank": False,
                   "url": f"{URL}?dtab=changes{TR}&var-cluster=${{cluster}}&var-since=1d&${{show:queryparam}}"
                          "&${severity:queryparam}&${namespace:queryparam}&${workload:queryparam}"}]
    return p


# SQL: how many seconds the deadline of table {} has passed.
LATE = "UNIX_TIMESTAMP() - {}.due_at"


def span(seconds_sql):
    """SQL: a number of seconds as whole days ("26d"), or whole hours below a day ("5h")."""
    return (f"CASE WHEN {seconds_sql} >= 86400 THEN CONCAT(CAST(FLOOR(({seconds_sql}) / 86400) AS SIGNED), 'd') "
            f"ELSE CONCAT(CAST(FLOOR(({seconds_sql}) / 3600) AS SIGNED), 'h') END")


def todo():
    # Unfiltered facts: the rows come from the alerts, which know no image, CVE or severity filter; with filtered
    # facts the chips and the CVE column went half empty ("see the alert") while the rows stayed.
    w, refs = with_views("al", "f", "e", "k", "x", "due", unfiltered=True)
    s = f"""{w}, td AS (
  SELECT namespace, workload, container,
    MAX(CASE severity WHEN 'critical' THEN 3 WHEN 'warning' THEN 2 ELSE 1 END) AS sevr,
    MAX(CASE WHEN alertname IN ('VulnerabilityRelevantKEV', 'VulnerabilityRelevantKEVPublic',
      'VulnerabilityRelevantKEVRestricted') THEN 1 ELSE 0 END)
      AS a_kev,
    MAX(CASE WHEN alertname = 'VulnerabilityRelevantHighEPSS' THEN 1 ELSE 0 END) AS a_epss,
    MAX(CASE WHEN alertname = 'VulnerabilityRelevantCriticalFixable' THEN 1 ELSE 0 END) AS a_fix,
    MAX(CASE WHEN alertname = 'VulnerabilityRelevantCriticalUnfixed' THEN 1 ELSE 0 END) AS a_unfix,
    MAX(CASE WHEN alertname = 'VulnerabilityRelevantOverdue' THEN 1 ELSE 0 END) AS a_due
  FROM al GROUP BY namespace, workload, container),
rc AS (
  SELECT f.namespace, f.workload, f.container, f.cve, f.prio, COALESCE(k.kx, 0) AS kx,
    COALESCE(e.epss, -1) AS epss, CASE WHEN due.due_at < UNIX_TIMESTAMP() THEN 1 ELSE 0 END AS late
  FROM f LEFT JOIN k ON k.cve = f.cve LEFT JOIN e ON e.cve = f.cve LEFT JOIN due ON due.namespace = f.namespace
    AND due.workload = f.workload AND due.container = f.container AND due.cve = f.cve),
trig AS (
  SELECT rc.*, ROW_NUMBER() OVER (PARTITION BY namespace, workload, container ORDER BY prio, late DESC, epss DESC,
    cve) AS rn
  FROM rc WHERE prio < 7 OR late = 1),
od AS (SELECT namespace, workload, container, MIN(due_at) AS due_at FROM due WHERE due_at < UNIX_TIMESTAMP()
  GROUP BY namespace, workload, container),
tc AS (SELECT namespace, workload, container, COUNT(*) AS n, MAX(CASE WHEN rn = 1 THEN cve END) AS first_cve
  FROM trig GROUP BY namespace, workload, container),
me AS (SELECT namespace, workload, container, MAX(epss) AS epss, COUNT(*) AS n, MAX(kx) AS kx,
    MIN(prio) AS prio FROM rc GROUP BY namespace, workload, container),
acc AS (SELECT namespace, workload, MAX(CASE access WHEN 'public' THEN 3 WHEN 'restricted' THEN 2 ELSE 1 END) AS a
  FROM x GROUP BY namespace, workload)
SELECT td.sevr AS sevrank,
  CONCAT(td.namespace, '/', td.workload) AS Workload, td.namespace AS ns, td.workload AS wl,
  td.container AS Container,
  CONCAT(
    CASE WHEN a_kev = 1 THEN {kev_chip('me.kx')} ELSE '' END,
    CASE WHEN a_epss = 1 AND me.epss >= {EPSS_MIN} THEN {chip_sql("CONCAT('EPSS ', " + pct('me.epss') + ")", AMBER)}
      WHEN a_epss = 1 THEN {chip(f'EPSS ≥ {round(EPSS_MIN * 100)}%', AMBER)} ELSE '' END,
    CASE acc.a WHEN 3 THEN {chip('public', EXPOSURE_C)} WHEN 2 THEN {chip('restricted', EXPOSURE_C)}
      WHEN 1 THEN {chip('unknown', EXPOSURE_C)} ELSE '' END,
    CASE WHEN a_fix = 1 THEN {chip('fixable critical', FIX_C)} ELSE '' END,
    CASE WHEN a_unfix = 1 THEN {chip('critical without fix', NEUTRAL)} ELSE '' END,
    CASE WHEN a_due = 1 AND od.due_at IS NOT NULL THEN {chip_sql(f"CONCAT('overdue ', {span(LATE.format('od'))})", RED)}
      WHEN a_due = 1 THEN {chip('overdue', RED)} ELSE '' END) AS Why,
  CASE WHEN tc.first_cve IS NULL THEN '' ELSE CONCAT({a(tab_link("CVEs", cve="tc.first_cve"), "tc.first_cve")},
    CASE WHEN me.n > 1 THEN CONCAT(' · ', {a(tab_link("CVEs", namespace="td.namespace", workload="td.workload",
                                                    cve="'$__all'"), "CONCAT('+', me.n - 1, ' more')")})
      ELSE '' END) END AS CVEs
FROM td
LEFT JOIN tc ON tc.namespace = td.namespace AND tc.workload = td.workload AND tc.container = td.container
LEFT JOIN me ON me.namespace = td.namespace AND me.workload = td.workload AND me.container = td.container
LEFT JOIN acc ON acc.namespace = td.namespace AND acc.workload = td.workload
LEFT JOIN od ON od.namespace = td.namespace AND od.workload = td.workload AND od.container = td.container
ORDER BY COALESCE(me.prio, 8), td.sevr DESC, td.a_kev DESC, COALESCE(acc.a, 0) DESC, COALESCE(me.epss, -1) DESC,
  td.a_fix DESC, td.namespace, td.workload, td.container"""
    # The exporter's priority of the container's most urgent loaded CVE first, so the order is the alerts' own (a
    # row whose alert still fires while the data no longer holds its CVEs comes last). Then as before: the alert
    # severity, KEV, the most open exposure, EPSS, a fixable critical. Sorting by name put a plain "fix" row above
    # the KEV + EPSS 94% rows (seen 2026-11-13).
    return table("To do today", "One row per workload container with a firing vulnerability alert, by the priority "
                 "of its most urgent loaded CVE: exploited and exposed, critical and exposed, exploited, an EPSS of "
                 "10% or more, a critical with a fix, a critical without. Follows Namespace and Workload only: the "
                 "alerts know no image, CVE or severity filter. "
                 "KEV: a loaded CVE is exploited in the wild. EPSS: the highest chance of exploitation in the next "
                 "30 days among its loaded CVEs. public / restricted / unknown: how it can be "
                 "reached from outside; no chip: not exposed. fixable critical: a loaded critical has a fixed package "
                 "version (the image itself may not have a release with it yet); critical without fix: one has none. "
                 "overdue: a loaded CVE is past its SLA deadline, by the longest it is over (the terms are set on "
                 "the exporter, see the Due column of the CVEs tab). "
                 "CVEs: the worst CVE that triggered an alert (empty when the data no longer holds the alert's "
                 "CVEs), then how many other loaded CVEs the container has: click the CVE for that CVE, "
                 "click +N more for every CVE of the workload on the CVEs tab.", refs + [sql(s)],
                 html("Why", "CVEs") + hide("sevrank", "ns", "wl") + [width("Workload", 380), width("Container", 180),
                 dlink("Workload", "Workloads", namespace=fld("ns"), workload=fld("wl")),
                 # Two links in one cell (a data link opens one URL per column): the CVE itself, and every CVE
                 # of the workload (the CVEs tab sorts exploited first) behind "+N more".
                 width("CVEs", 260)],
                 "Nothing to do today (grey verdict: the data is not current)")


def strip_v(v):
    """SQL: a version without a leading v or go (Grype's Go stdlib versions, go1.24.4)."""
    return f"CASE WHEN {v} LIKE 'go%' THEN SUBSTRING({v}, 3) WHEN {v} LIKE 'v%' THEN SUBSTRING({v}, 2) ELSE {v} END"


def version_key(v):
    """SQL: a sortable number for a version string already passed through strip_v: major * 1e8 + minor * 1e4 + patch.
    ponytail: suffixes (-rc.3) and more than three parts are ignored; patch numbers above 9999 collide."""
    dots = f"(LENGTH({v}) - LENGTH(REPLACE({v}, '.', '')))"
    return (f"(CAST(SUBSTRING_INDEX({v}, '.', 1) AS SIGNED) * 100000000 + "
            f"CASE WHEN {dots} >= 1 THEN CAST(SUBSTRING_INDEX(SUBSTRING_INDEX({v}, '.', 2), '.', -1) AS SIGNED) * 10000 "
            f"ELSE 0 END + CASE WHEN {dots} >= 2 THEN CAST(SUBSTRING_INDEX(SUBSTRING_INDEX({v}, '.', 3), '.', -1) "
            "AS SIGNED) ELSE 0 END)")


# Grype lists one fixed version per release line ("1.23.12,1.24.9"). FIX_CVE picks, per CVE, the smallest one above
# the installed version (fx.fv); FIX_TARGET adds the version to upgrade a package to: the highest of those over the
# package's CVEs (all CVEs of the package version, loaded or not). Up to four release lines per CVE.
# Reads fact tables, not views: built on the view v, it tripped a bug in Grafana's SQL engine when v is joined again in
# the same expression. The CVEs a panel shows: the loaded ones (PRV) and, with Show all, every one (PV); the fix target
# needs every fixed CVE of the package version (PVF).
_FIX_COLS = "digest, package, version, cve, fixed_version, __value__"
FIX_SHOWN = (f"SELECT {_FIX_COLS} FROM PRV WHERE fix_state = 'fixed' "
             f"UNION ALL SELECT {_FIX_COLS} FROM PV WHERE fix_state = 'fixed'")
FIX_LOADED = f"SELECT {_FIX_COLS} FROM PRV WHERE fix_state = 'fixed'"
FIX_ALL = f"SELECT {_FIX_COLS} FROM PVF"


def fix_cve(src):
    return f"""fe AS (
  SELECT p.digest, p.package, p.version, p.cve,
    TRIM(SUBSTRING_INDEX(SUBSTRING_INDEX(p.fixed_version, ',', i.n), ',', -1)) AS fv
  FROM ({src}) AS p JOIN (SELECT 1 AS n UNION ALL SELECT 2 UNION ALL SELECT 3 UNION ALL SELECT 4) AS i
    ON i.n <= 1 + LENGTH(p.fixed_version) - LENGTH(REPLACE(p.fixed_version, ',', ''))
  WHERE p.__value__ >= 0),
fs AS (SELECT fe.*, {strip_v('fe.fv')} AS sf, {strip_v('fe.version')} AS si FROM fe),
fk AS (SELECT fs.*, {version_key('sf')} AS fkey, {version_key('si')} AS ikey FROM fs),
fc AS (SELECT fk.*, ROW_NUMBER() OVER (PARTITION BY digest, package, version, cve
    ORDER BY CASE WHEN fkey > ikey THEN 0 ELSE 1 END, CASE WHEN fkey > ikey THEN fkey ELSE -fkey END) AS rn FROM fk),
fx AS (SELECT digest, package, version, cve, fv FROM fc WHERE rn = 1)"""


FIX_CVE = fix_cve(FIX_SHOWN)
FIX_TARGET = fix_cve(FIX_ALL) + """,
ft AS (SELECT fc.*, ROW_NUMBER() OVER (PARTITION BY digest, package, version ORDER BY fkey DESC) AS rn2
  FROM fc WHERE rn = 1),
tgt AS (SELECT digest, package, version, fv AS target, fkey FROM ft WHERE rn2 = 1)"""


def fx_join(t):
    """The fix version of one CVE row (FIX_CVE, which the panel's WITH must include); join it in the final SELECT."""
    return (f"LEFT JOIN fx ON fx.digest = {t}.digest AND fx.package = {t}.package AND fx.version = {t}.version "
            f"AND fx.cve = {t}.cve")


def upgrade_rows(relevant_only):
    """Rows of the Top upgrades and Upgrades tables: one per image, package and installed version with a fix. The
    target version (FIX_TARGET, which the panel's WITH must include) is joined in the final SELECT: joining it here
    trips a bug in Grafana's SQL engine."""
    if relevant_only:
        return ("SELECT image, tag, digest, package, version, COUNT(DISTINCT cve) AS clears, "
                "COUNT(DISTINCT CONCAT(namespace, '/', workload)) AS workloads "
                "FROM rv WHERE fix_state = 'fixed' GROUP BY image, tag, digest, package, version")
    return ("SELECT v.image, v.tag, v.digest, v.package, v.version, "
            "COUNT(DISTINCT rv.cve) AS clears, COUNT(DISTINCT v.cve) AS clears_all, "
            "COUNT(DISTINCT CONCAT(w.namespace, '/', w.workload)) AS workloads "
            "FROM v LEFT JOIN rv ON rv.digest = v.digest AND rv.cve = v.cve AND rv.package = v.package "
            "AND rv.version = v.version JOIN w ON w.digest = v.digest "
            "WHERE v.fix_state = 'fixed' GROUP BY v.image, v.tag, v.digest, v.package, v.version")


TARGET_JOIN = "LEFT JOIN tgt ON tgt.digest = u.digest AND tgt.package = u.package AND tgt.version = u.version"


def top_upgrades():
    w, refs = with_views("rv", "vf", fixed=True, cols={
        "rv": ("namespace", "workload", "image", "tag", "digest", "cve", "package", "version", "fix_state"),
        "vf": ("digest", "cve", "package", "version", "fixed_version")})
    s = f"""{w}, {FIX_TARGET}, u AS ({upgrade_rows(True)})
SELECT {image_ref("u")} AS Image, u.image AS img,
  {fix_block("u.package", "u.version", "'fixed'", "COALESCE(tgt.target, '?')")} AS Fix, u.clears AS Clears,
  u.workloads AS Workloads
FROM u {TARGET_JOIN} ORDER BY u.clears DESC, u.workloads DESC, {image_ref("u")}, u.package LIMIT 10"""
    p = table("Top upgrades", "The ten package bumps that clear the most loaded CVEs. Fix: the package, the installed "
              "version and the lowest version that fixes all CVEs of that package version, as on the Upgrades tab. "
              "Clears: unique loaded CVEs it removes. A fixed package version does not mean the image has a release "
              "with it yet. The panel link opens the full list on the Upgrades tab.", refs + [sql(s)],
              html("Fix") + hide("img") + [dlink("Image", "Images", image=fld("img"))]
              + [width("Clears", 90), width("Workloads", 100)], "Nothing to upgrade")
    p["links"] = [panel_link("Upgrades")]
    return p


def panel_link(tab):
    """A panel link (top-left corner icon) to a tab, keeping every variable."""
    keep = "".join(f"&${{{v}:queryparam}}" for v in ("show", "severity", "namespace", "workload", "image", "cve"))
    return {"title": f"Open the {tab} tab", "url": f"{URL}?dtab={tab.lower()}{TR}&var-cluster=${{cluster}}{keep}",
            "targetBlank": False}


def today():
    return [(verdict(), 0, 0, 11, 5), (exposure_card(), 11, 0, 7, 5), (fleet(), 18, 0, 6, 5), (funnel(), 0, 5, 24, 5),
            (top_namespaces(), 0, 10, 8, 9), (most_widespread(), 8, 10, 8, 9), (changed_today(), 16, 10, 8, 9),
            (todo(), 0, 19, 24, 12), (top_upgrades(), 0, 31, 24, 10)]


ACCESS_RANK = "CASE access WHEN 'public' THEN 3 WHEN 'restricted' THEN 2 ELSE 1 END"


def access_chip(rank_sql):
    return (f"CASE {rank_sql} WHEN 3 THEN {chip('public', EXPOSURE_C)} WHEN 2 THEN {chip('restricted', EXPOSURE_C)} "
            f"WHEN 1 THEN {chip('unknown', EXPOSURE_C)} ELSE {chip('internal', NEUTRAL)} END")


def epss_chip(epss_sql):
    """EPSS as a chip: amber from the alert threshold, grey below it, nothing without a score."""
    label = f"CONCAT('EPSS ', {pct(epss_sql)})"
    return (f"CASE WHEN {epss_sql} >= {EPSS_MIN} THEN {chip_sql(label, AMBER)} "
            f"WHEN {epss_sql} >= 0 THEN {chip_sql(label, NEUTRAL)} ELSE '' END")


def fix_block(pkg_sql, version_sql, state_sql, fix_sql):
    """One package's fix: the package, the installed version (grey), an arrow and the fixed version (green), or
    "no fix". The fixed version is the smallest one above the installed version (FIX_CVE)."""
    mono = "font-family:monospace;font-size:12px"
    box = f"{mono};padding:1px 6px;border-radius:4px"
    # Inline, not inline-flex: a flex row never wraps, so a long package name pushed the fixed version out of the cell
    # (seen 2026-11-13: "github.com/andybalholm/brotli v1.2.0 → 1"). Plain spaces let the block wrap.
    return (f"CONCAT('<span style=\"display:inline-block;margin:2px 12px 2px 0\">"
            f"<span style=\"{mono}\">', {pkg_sql}, '</span> <span style=\"{box};background:{NEUTRAL}33\">', "
            f"{version_sql}, '</span> ', CASE WHEN {state_sql} = 'fixed' THEN CONCAT('<span style=\"color:{FIX_C};"
            f"font-weight:600\">→</span> <span style=\"{box};font-weight:600;background:{FIX_C};color:#fff\">', "
            f"{fix_sql}, '</span>') ELSE {chip('no fix', NEUTRAL)} END, '</span>')")


# CVEs of the selected workload containers, following `show`: loaded ones, or all of their image(s).
SHOWN_CVES = show_union(
    "SELECT namespace, workload, container, image, tag, digest, cve, package, version, severity, fixed_version, "
    "fix_state FROM rv",
    "SELECT w.namespace, w.workload, w.container, v.image, v.tag, v.digest, v.cve, v.package, v.version, v.severity, "
    "v.fixed_version, v.fix_state FROM w JOIN v ON v.digest = w.digest")


def workloads_table():
    """Loaded and all CVEs per severity side by side, riskiest first."""
    w, refs = with_views("f", "va", "w", "e", "k", "x", "ini")
    counts = ", ".join(f"SUM(CASE WHEN sevr = {r} THEN 1 ELSE 0 END) AS {c}" for r, c in ((3, "c"), (2, "h"), (1, "m")))
    # KEV, EPSS and Fixable follow Show, as the CVE list under this table: with Show all a row that is only there
    # for a CVE nothing loads said nothing about it, while the list below called it exploited (seen 2027-01-01: a
    # critical on both exploited lists, in the image and not loaded).
    def shown(col):
        return f"CASE WHEN '$show' = 'all' THEN an.{col} ELSE ln.{col} END"
    s = f"""{w}, ac AS (SELECT w.namespace, w.workload, w.container, v.cve, MAX({sev_rank('v.severity')}) AS sevr,
    MAX(CASE WHEN v.fix_state = 'fixed' THEN 1 ELSE 0 END) AS fix
  FROM w JOIN va AS v ON v.digest = w.digest GROUP BY w.namespace, w.workload, w.container, v.cve),
ln AS (SELECT f.namespace, f.workload, f.container, {counts}, SUM(f.fix) AS fixable, SUM(f.kev) AS kev,
    MIN(f.prio) AS prio, MAX(COALESCE(e.epss, -1)) AS epss
  FROM f LEFT JOIN e ON e.cve = f.cve GROUP BY f.namespace, f.workload, f.container),
an AS (SELECT ac.namespace, ac.workload, ac.container, {counts}, SUM(ac.fix) AS fixable,
    SUM(CASE WHEN k.cve IS NULL THEN 0 ELSE 1 END) AS kev, MAX(COALESCE(e.epss, -1)) AS epss
  FROM ac LEFT JOIN k ON k.cve = ac.cve LEFT JOIN e ON e.cve = ac.cve
  GROUP BY ac.namespace, ac.workload, ac.container),
acc AS (SELECT namespace, workload, MAX({ACCESS_RANK}) AS a FROM x GROUP BY namespace, workload)
SELECT COALESCE(ln.prio, 8) AS prio_sort, COALESCE(acc.a, 0) AS exp_sort, COALESCE(ln.c, 0) AS c_sort,
  COALESCE(ln.h, 0) AS h_sort,
  an.namespace AS Namespace,
  an.workload AS Workload,
  CONCAT(an.container, CASE WHEN ini.container IS NULL THEN '' ELSE CONCAT(' ', {chip('init', NEUTRAL)}) END)
    AS Container,
  {sev_bar("COALESCE(ln.c, 0)", "COALESCE(ln.h, 0)", "COALESCE(ln.m, 0)")} AS Loaded,
  {sev_bar("an.c", "an.h", "an.m", solid=False)} AS `All`,
  CASE WHEN {shown("kev")} > 0 THEN {chip_sql(f"CONCAT('KEV ×', {shown('kev')})", RED)}
    ELSE '' END AS KEV,
  CASE WHEN {shown("epss")} >= 0 THEN {shown("epss")} END AS EPSS,
  COALESCE({shown("fixable")}, 0) AS Fixable,
  {access_chip("acc.a")} AS Exposure
FROM an
LEFT JOIN ln ON ln.namespace = an.namespace AND ln.workload = an.workload AND ln.container = an.container
LEFT JOIN acc ON acc.namespace = an.namespace AND acc.workload = an.workload
LEFT JOIN ini ON ini.namespace = an.namespace AND ini.workload = an.workload AND ini.container = an.container
ORDER BY prio_sort, c_sort DESC, exp_sort DESC, h_sort DESC, an.namespace, an.workload, an.container"""
    # The order is the exporter's priority of the container's most urgent loaded CVE, as To do today and the alerts:
    # KEV and exposed, an exposed critical, KEV, a high EPSS, a critical with a fix, a critical without. Then the
    # number of criticals, exposure alone (which fires nothing by itself) and highs. Exposure before criticals put a
    # restricted workload with one high above an internal one with two criticals (seen 2026-11-13).
    cols = ["Loaded", "All"]
    return table("Workloads", "One row per workload container with a CVE in its image, by the priority of its most "
                 "urgent loaded CVE: exploited and exposed, critical and exposed, exploited, an EPSS of 10% or more, "
                 "a critical with a fix, a critical without; then loaded criticals, exposure, loaded highs. "
                 "init: an init container, which runs briefly "
                 "at start, so nothing of its image is loaded. KEV, EPSS and Fixable follow Show: the loaded CVEs, "
                 "or all in the image. KEV: CVEs on CISA's KEV catalog or ENISA's exploited list. EPSS: the "
                 "highest chance of exploitation in the next 30 days among them (a row holds several CVEs, so the "
                 "highest one; orange from 10%, the alert threshold; – when none has a score). Loaded and All: "
                 "unique "
                 "critical (purple), high (red) and medium (orange) CVEs whose package the container loads at runtime "
                 "and all in its image. "
                 "Fixable: CVEs with a fixed version. Exposure: the most open way in from outside the cluster; "
                 "internal when there is none. Click a workload to select it.", refs + [sql(s)],
                 html("Container", "Exposure", "KEV", *cols)
                 + [dlink("Workload", "Workloads", namespace=fld("Namespace"), workload=fld("Workload"))]
                 + hide("prio_sort", "exp_sort", "c_sort", "h_sort")
                 + [by("EPSS", {"id": "unit", "value": "percentunit"}, {"id": "decimals", "value": 0},
                       {"id": "noValue", "value": "–"}, {"id": "custom.cellOptions", "value": {"type": "color-text"}},
                       {"id": "color", "value": {"mode": "thresholds"}},
                       {"id": "thresholds", "value": thresholds((NEUTRAL, None), (AMBER, EPSS_MIN))})]
                 + [width("Namespace", 175), width("Container", 190), width("Exposure", 105), width("KEV", 85),
                    width("EPSS", 105), width("Fixable", 75)]
                 + [width(c, 150) for c in cols], "No CVEs match")


def severity_donut():
    w, refs = with_views("rv", cols={"rv": ("cve", "severity")})
    s = f"""{w}, t AS (SELECT cve, MAX({sev_rank('severity')}) AS sevr FROM rv GROUP BY cve)
SELECT SUM(CASE WHEN sevr = 3 THEN 1 ELSE 0 END) AS Critical, SUM(CASE WHEN sevr = 2 THEN 1 ELSE 0 END) AS High,
  SUM(CASE WHEN sevr = 1 THEN 1 ELSE 0 END) AS Medium FROM t HAVING COUNT(*) > 0"""
    # No row for an empty selection (HAVING): Grafana then shows noValue instead of an empty ring.
    return {"type": "piechart", "title": "Loaded CVEs by severity",
            "description": "Unique CVEs whose package the selected workloads load at runtime, per severity. With all "
                           "workloads selected this is the whole cluster; click a workload below to see its own.",
            "targets": refs + [sql(s)],
            "fieldConfig": {"defaults": {"unit": "none", "decimals": 0, "color": {"mode": "fixed"},
                                         "noValue": "No CVEs in the selection"},
                            "overrides": [by(n.capitalize(), {"id": "color", "value": {"mode": "fixed",
                                                                                       "fixedColor": c}})
                                          for n, c in SEV.items()]},
            # No labels in the ring: Grafana places them for a full pie, so on a donut they land half in the hole.
            # No legend either: Grafana 13.3 sorts it by value whatever sortBy says, so High came before Critical.
            # A legend panel next to the donut (donut_legend, or Loaded of all on Workloads) keeps the order.
            "options": {"pieType": "donut", "displayLabels": [],
                        "reduceOptions": {"values": False, "calcs": ["lastNotNull"], "fields": ""},
                        "legend": {"displayMode": "list", "placement": "right", "showLegend": False, "values": []},
                        "tooltip": {"mode": "single", "sort": "none"}}}


def donut_legend(title, donut, colors):
    """The donut's legend as a small HTML panel in a fixed order (colors: name -> colour, in order): count and share.
    Reuses the donut's own SQL; its final SELECT becomes the CTE dd."""
    expr = donut["targets"][-1]["sql"]
    head, sel = expr.rsplit("\nSELECT ", 1)
    total = " + ".join(f"COALESCE({n}, 0)" for n in colors)
    rows = ", ".join(
        f"'<div style=\"font-size:14px;margin:6px 0\"><span style=\"display:inline-block;width:10px;height:10px;"
        f"border-radius:2px;margin-right:8px;background:{c}\"></span>{n} <span style=\"font-weight:600\">', "
        f"COALESCE({n}, 0), '</span> <span style=\"color:{NEUTRAL}\">', "
        f"CASE WHEN t > 0 THEN FLOOR(COALESCE({n}, 0) * 100 / t + 0.5) ELSE 0 END, '%</span></div>'"
        for n, c in colors.items())
    s = f"{head},\ndd AS (SELECT {sel}),\ndt AS (SELECT dd.*, {total} AS t FROM dd)\nSELECT CONCAT({rows}) AS Legend FROM dt"
    return table(title, donut["description"] + " The numbers of the donut, in a fixed order.",
                 donut["targets"][:-1] + [sql(s)], html("Legend"), " ", header=False)


SEV_LEGEND = {n.capitalize(): c for n, c in SEV.items()}


def loaded_of_all():
    w, refs = with_views("rv", "va", "w", cols={"rv": ("cve", "severity", "fix_state"),
                                                "va": ("digest", "cve", "severity")})
    s = f"""{w}, lt AS (SELECT cve, MAX({sev_rank('severity')}) AS sevr FROM rv GROUP BY cve),
at AS (SELECT v.cve, MAX({sev_rank('v.severity')}) AS sevr FROM va AS v JOIN w ON w.digest = v.digest GROUP BY v.cve),
lf AS (SELECT COUNT(DISTINCT cve) AS n FROM rv WHERE fix_state = 'fixed'),
l AS (SELECT SUM(CASE WHEN sevr = 3 THEN 1 ELSE 0 END) AS c, SUM(CASE WHEN sevr = 2 THEN 1 ELSE 0 END) AS h,
    SUM(CASE WHEN sevr = 1 THEN 1 ELSE 0 END) AS m FROM lt),
al AS (SELECT SUM(CASE WHEN sevr = 3 THEN 1 ELSE 0 END) AS c, SUM(CASE WHEN sevr = 2 THEN 1 ELSE 0 END) AS h,
    SUM(CASE WHEN sevr = 1 THEN 1 ELSE 0 END) AS m FROM at)
SELECT CONCAT({", ' ', ".join(
        f"'<div style=\"font-size:14px;margin:6px 0\"><span style=\"display:inline-block;width:10px;height:10px;"
        f"border-radius:2px;margin-right:8px;background:{SEV[sev]}\"></span>{sev.capitalize()} "
        f"<span style=\"font-weight:600\">', COALESCE(l.{k}, 0), '</span> / ', COALESCE(al.{k}, 0), '</div>'"
        for sev, k in (("critical", "c"), ("high", "h"), ("medium", "m")))},
  '<div style="font-size:12px;color:{NEUTRAL};margin-top:8px">loaded / all in the images · ', COALESCE(lf.n, 0),
  ' loaded with a fix</div>') AS Summary
FROM l, al, lf"""
    return table("Loaded of all", "Per severity: unique CVEs the selected workloads load at runtime, against all CVEs "
                 "in their images.", refs + [sql(s)], html("Summary"), "No CVEs", header=False)


def reached_table():
    w, refs = with_views("x")
    s = f"""{w}
SELECT CONCAT(namespace, '/', workload) AS Workload, via AS Via, gateway AS Gateway, hostname AS Hostname,
  {access_chip(ACCESS_RANK)} AS Access
FROM x ORDER BY {ACCESS_RANK} DESC, namespace, workload, via, gateway, hostname"""
    return table("How it is reached", "Entry points of the selected workloads: a Gateway API route, an Ingress or a "
                 "LoadBalancer or NodePort Service. public: the load balancer has no source IP filter; restricted: it "
                 "has one; unknown: a NodePort, or no load balancer found. Follows Namespace and Workload only: an "
                 "entry point has no image or CVE.", refs + [sql(s)], html("Access"),
                 "Not reachable from outside the cluster")


def workload_cves_table():
    w, refs = with_views("rv", "v", "w", "e", "k", "n")
    s = f"""{w}, {FIX_CVE}, sc AS ({SHOWN_CVES}),
c AS (SELECT DISTINCT sc.namespace, sc.workload, sc.image, sc.tag, sc.digest, sc.cve, sc.package, sc.version, sc.severity, sc.fixed_version,
    sc.fix_state, CASE WHEN k.cve IS NULL THEN 0 ELSE 1 END AS c_kev, COALESCE(k.kx, 0) AS c_kx,
    COALESCE(e.epss, -1) AS c_epss,
    CASE WHEN n.cve IS NULL THEN 0 ELSE 1 END AS c_new, CASE WHEN rl.cve IS NULL THEN 0 ELSE 1 END AS c_loaded
  FROM sc LEFT JOIN k ON k.cve = sc.cve LEFT JOIN e ON e.cve = sc.cve
  LEFT JOIN n ON n.digest = sc.digest AND n.cve = sc.cve AND n.package = sc.package AND n.version = sc.version
  LEFT JOIN (SELECT DISTINCT namespace, workload, digest, cve, package, version FROM rv) AS rl
    ON rl.namespace = sc.namespace AND rl.workload = sc.workload AND rl.digest = sc.digest AND rl.cve = sc.cve
    AND rl.package = sc.package AND rl.version = sc.version)
SELECT c.namespace AS Namespace, c.workload AS Workload, c.severity AS Severity, c.cve AS CVE,
  {short_image_ref("c")} AS Image, c.image AS img,
  CASE WHEN c_epss >= 0 THEN c_epss END AS EPSS,
  CONCAT(CASE WHEN '$show' = 'all' AND c_loaded = 1 THEN {chip('loaded', AMBER)} ELSE '' END,
    CASE WHEN c_kev = 1 THEN {kev_chip('c_kx')} ELSE '' END,
    CASE WHEN c_new = 1 THEN {chip('new', NEUTRAL)} ELSE '' END) AS Context,
  {fix_block("c.package", "c.version", "c.fix_state", "COALESCE(fx.fv, c.fixed_version)")} AS Fix
FROM c {fx_join('c')} ORDER BY c_loaded DESC, c_kev DESC, c_epss DESC, {sev_rank('c.severity')} DESC, c.cve, c.namespace, c.workload"""
    return table("CVEs of the selected workloads", "The CVEs of the selected workloads (following Show), exploited "
                 "first. loaded (Show all only): the workload loads the package; fix: the smallest fixed version above "
                 "the installed one; new: not there 24 hours ago. A CVE can appear twice when Grype rates it "
                 "differently per package. Click a CVE to see everywhere it is loaded, or an image to see how to fix "
                 "it on the Images tab.", refs + [sql(s)],
                 html("Fix", "Context") + hide("img") + [sev_pill("Severity"), EPSS_COLUMN]
                 + [dlink("CVE", "CVEs", cve=fld("CVE")), dlink("Image", "Images", image=fld("img"))]
                 + [width("Namespace", 160), width("Workload", 220), width("CVE", 190), width("EPSS", 75),
                    width("Context", 200)],
                 f"No CVEs match ({NEED_SELECTION})")


def workloads():
    return [(text("**Workloads**: the loaded CVEs and exposure of the selected workloads, every workload container "
                  "riskiest first, and the CVEs of the selection. Click a workload to select it, a CVE to see where "
                  "it is loaded, an image to see how to fix it (Images tab). **Show** switches the CVE list between "
                  "loaded and all."), 0, 0, 24, 2),
            (severity_donut(), 0, 2, 5, 8), (loaded_of_all(), 5, 2, 7, 8), (reached_table(), 12, 2, 12, 8),
            (workloads_table(), 0, 10, 24, 11), (workload_cves_table(), 0, 21, 24, 16)]


def advisory(col):
    # NVD knows CVE ids only; other schemes (ALAS, ELSA, PYSEC, RUSTSEC, ...) are on osv.dev.
    url = (f"CASE WHEN {col} LIKE 'GHSA-%' THEN CONCAT('https://github.com/advisories/', {col}) "
           f"WHEN {col} LIKE 'GO-%' THEN CONCAT('https://pkg.go.dev/vuln/', {col}) "
           f"WHEN {col} LIKE 'CVE-%' THEN CONCAT('https://nvd.nist.gov/vuln/detail/', {col}) "
           f"ELSE CONCAT('https://osv.dev/vulnerability/', {col}) END")
    name = (f"CASE WHEN {col} LIKE 'GHSA-%' THEN 'GitHub' WHEN {col} LIKE 'GO-%' THEN 'Go' "
            f"WHEN {col} LIKE 'CVE-%' THEN 'NVD' ELSE 'OSV' END")
    return f"CONCAT('<a href=\"', {url}, '\" target=\"_blank\">', {name}, '</a>')"


def sev_pill(col, display=None):
    """Severity as Grafana's native pill (coloured label with text) on a column with the plain values critical/high/
    medium, so the column filter and sorting keep working (an HTML chip would show its markup in the filter)."""
    props = [{"id": "custom.cellOptions", "value": {"type": "pill"}}, {"id": "custom.width", "value": 100},
             {"id": "custom.filterable", "value": True},
             {"id": "mappings", "value": [{"type": "value", "options": {
                 s_: {"text": s_.capitalize(), "color": c_, "index": i} for i, (s_, c_) in enumerate(SEV.items())}}]}]
    if display:
        props.insert(0, {"id": "displayName", "value": display})
    return by(col, *props)


SEV_STRIPE = sev_pill("sev", "Severity")


EPSS_COLUMN = by("EPSS", {"id": "unit", "value": "percentunit"}, {"id": "decimals", "value": 0},
                 {"id": "noValue", "value": "–"}, {"id": "custom.cellOptions", "value": {"type": "color-text"}},
                 {"id": "color", "value": {"mode": "thresholds"}},
                 {"id": "thresholds", "value": thresholds((NEUTRAL, None), (AMBER, EPSS_MIN))})


# One row per CVE of the selection (following Show), with the most open exposure of the workloads it is in.
CVE_ROWS = f"""sc AS ({SHOWN_CVES}),
acc AS (SELECT namespace, workload, MAX({ACCESS_RANK}) AS a FROM x GROUP BY namespace, workload),
c AS (SELECT sc.cve, MAX({sev_rank('sc.severity')}) AS sevr,
    GROUP_CONCAT(DISTINCT CASE WHEN sc.fix_state = 'fixed' THEN COALESCE(fx.fv, sc.fixed_version) END
      ORDER BY COALESCE(fx.fv, sc.fixed_version) SEPARATOR ' / ') AS fixes,
    MIN(sc.package) AS package, COUNT(DISTINCT sc.package) AS packages,
    MAX(COALESCE(acc.a, 0)) AS exposure
  FROM sc LEFT JOIN acc ON acc.namespace = sc.namespace AND acc.workload = sc.workload {fx_join("sc")}
  GROUP BY sc.cve),
lw AS (SELECT cve, COUNT(DISTINCT CONCAT(namespace, '/', workload)) AS n FROM sc GROUP BY cve),
r AS (SELECT c.*, CASE WHEN k.cve IS NULL THEN 0 ELSE 1 END AS kev, COALESCE(k.kx, 0) AS kx,
    COALESCE(e.epss, -1) AS epss,
    COALESCE(lw.n, 0) AS loaded
  FROM c LEFT JOIN k ON k.cve = c.cve LEFT JOIN e ON e.cve = c.cve LEFT JOIN lw ON lw.cve = c.cve)"""


# The fix blocks of each CVE: two packages, then +N more. CTE names must differ from the fact refIds (pkv, not pv: SQL
# names are case-insensitive and PV is a refId).
FIX_BLOCKS = f"""pkv AS (SELECT DISTINCT sc.cve, sc.package, sc.version, sc.fix_state, COALESCE(fx.fv, sc.fixed_version) AS fv
  FROM sc {fx_join("sc")}),
pkr AS (SELECT pkv.*, ROW_NUMBER() OVER (PARTITION BY cve ORDER BY package, version) AS rn FROM pkv),
pc AS (SELECT cve, COUNT(*) AS n, GROUP_CONCAT(CASE WHEN rn <= 2 THEN {fix_block("package", "version", "fix_state", "fv")}
    END ORDER BY rn SEPARATOR '') AS blocks FROM pkr GROUP BY cve)"""


def cves_table():
    w, refs = with_views("rv", "v", "w", "e", "k", "x", "pub")
    s = f"""{w}, {FIX_CVE}, {CVE_ROWS}, {FIX_BLOCKS}
SELECT CASE r.sevr WHEN 3 THEN 'critical' WHEN 2 THEN 'high' ELSE 'medium' END AS sev, r.cve AS CVE,
  CASE WHEN r.kev = 1 THEN {kev_chip('r.kx')} ELSE '' END AS KEV,
  CASE WHEN r.epss >= 0 THEN r.epss END AS EPSS,
  pub.published * 1000 AS published,
  CONCAT(pc.blocks, CASE WHEN pc.n > 2 THEN CONCAT('<span style="color:{NEUTRAL};font-size:12px">+', pc.n - 2,
    '&nbsp;more</span>') ELSE '' END) AS Fix,
  {access_chip("CASE WHEN r.exposure = 0 THEN NULL ELSE r.exposure END")} AS Exposure, r.loaded AS Workloads,
  {advisory("r.cve")} AS Advisory
FROM r LEFT JOIN pc ON pc.cve = r.cve LEFT JOIN pub ON pub.cve = r.cve
ORDER BY r.kev DESC, r.kx DESC, r.epss DESC, r.sevr DESC, r.cve"""
    return table("CVEs", "One row per CVE (following Show), exploited first: on CISA's KEV catalog or ENISA's "
                 "exploited list, then by EPSS (the "
                 "chance of exploitation in the next 30 days, orange from 10%), then severity (purple critical, red "
                 "high, orange medium). Fix: per package the installed version and the smallest fixed "
                 "version above it (two packages, then +N more). Workloads: workloads that load it (Show all: that "
                 "run an image with it). Exposure: the most open way in to those workloads. Click a CVE to see where "
                 "it is loaded. KEV: on CISA's catalog, EUVD: on ENISA's list; ransomware: CISA knows ransomware "
                 "campaigns use it. Published: the day the CVE was published (empty while the exporter has not "
                 "looked it up yet). SLA deadlines are on the SLA tab.",
                 refs + [sql(s)],
                 html("KEV", "Fix", "Exposure", "Advisory")
                 + [EPSS_COLUMN, SEV_STRIPE, dlink("CVE", "CVEs", cve=fld("CVE")),
                    # A number, so the column sorts by date; the day first, as people here write it.
                    by("published", {"id": "displayName", "value": "Published"}, {"id": "unit", "value": DATE},
                       {"id": "custom.width", "value": 120}, {"id": "noValue", "value": "–"})]
                 + [width("CVE", 190), width("KEV", 205), width("EPSS", 75), width("Workloads", 105),
                    width("Exposure", 105), width("Advisory", 85)], f"No CVEs match ({NEED_SELECTION})")


def cves_donut():
    w, refs = with_views("rv", "v", "w")
    s = f"""{w}, sc AS ({SHOWN_CVES}), t AS (SELECT cve, MAX({sev_rank('severity')}) AS sevr FROM sc GROUP BY cve)
SELECT SUM(CASE WHEN sevr = 3 THEN 1 ELSE 0 END) AS Critical, SUM(CASE WHEN sevr = 2 THEN 1 ELSE 0 END) AS High,
  SUM(CASE WHEN sevr = 1 THEN 1 ELSE 0 END) AS Medium FROM t HAVING COUNT(*) > 0"""
    p = severity_donut()
    p.update({"title": "CVEs by severity", "description": "Unique CVEs of the selection per severity, following Show "
              "(loaded or all).", "targets": refs + [sql(s)]})
    p["fieldConfig"]["defaults"]["noValue"] = f"No CVEs in the selection ({NEED_SELECTION})"
    return p


def exploitability_tiles():
    w, refs = with_views("rv", "v", "w", "e", "k", "x")
    row = tiles((RED, "kev", "on KEV", None), (AMBER, "hi", f"EPSS ≥ {round(EPSS_MIN * 100)}%", None),
                (FIX_C, "fixed", "with a fix", None), (EXPOSURE_C, "exposed", "in an exposed workload", None))
    s = f"""{w}, {FIX_CVE}, {CVE_ROWS},
t AS (SELECT COALESCE(SUM(kev), 0) AS kev, COALESCE(SUM(CASE WHEN epss >= {EPSS_MIN} THEN 1 ELSE 0 END), 0) AS hi,
    COALESCE(SUM(CASE WHEN fixes IS NOT NULL AND fixes <> '' THEN 1 ELSE 0 END), 0) AS fixed,
    COALESCE(SUM(CASE WHEN exposure > 0 THEN 1 ELSE 0 END), 0) AS exposed FROM r)
SELECT {needs_selection("CONCAT(" + row + ")")} AS Exploitability FROM t"""
    return table("Exploitability", "How many CVEs of the selection (following Show) are on CISA's KEV catalog or "
                 "ENISA's exploited list, have an "
                 "EPSS of 10% or more, have a fixed version, and are in a workload that can be reached from outside "
                 "the cluster (any severity, exploitable or not: not the funnel's last step).",
                 refs + [PV_SHOWN, sql(s)], html("Exploitability"), "No CVEs", header=False)


def loaded_where_table():
    w, refs = with_views("rv", "x")
    s = f"""{w}, {fix_cve(FIX_LOADED)}, acc AS (SELECT namespace, workload, MAX({ACCESS_RANK}) AS a FROM x GROUP BY namespace, workload)
SELECT DISTINCT rv.severity AS Severity, rv.cve AS CVE, rv.namespace AS Namespace,
  rv.workload AS Workload,
  rv.container AS Container, {short_image_ref("rv")} AS Image, rv.image AS img,
  {fix_block("rv.package", "rv.version", "rv.fix_state", "COALESCE(fx.fv, rv.fixed_version)")} AS Fix,
  {access_chip("acc.a")} AS Exposure,
  COALESCE(acc.a, 0) AS exp_sort, {sev_rank('rv.severity')} AS sev_sort
FROM rv LEFT JOIN acc ON acc.namespace = rv.namespace AND acc.workload = rv.workload {fx_join("rv")}
ORDER BY sev_sort DESC, CVE, exp_sort DESC, Namespace, rv.workload, Container"""
    # The CVE column is there for the unfiltered case (CVE = All): without it the rows were indistinguishable.
    return table("Where it is loaded", "The workload containers that load the selected CVE: click a CVE above, or "
                 "pick one in the CVE variable; with every CVE selected, one row per CVE and container. Click a "
                 "workload to open it on the Workloads tab, an image to see how to fix it.", refs + [sql(s)],
                 html("Fix", "Exposure") + hide("exp_sort", "sev_sort", "img") + [sev_pill("Severity")]
                 + [dlink("CVE", "CVEs", cve=fld("CVE")),
                    dlink("Workload", "Workloads", namespace=fld("Namespace"), workload=fld("Workload")),
                    dlink("Image", "Images", image=fld("img"))]
                 + [width("CVE", 190), width("Namespace", 160), width("Exposure", 105)], "Not loaded by any workload")


def cves():
    return [(text("**CVEs**: the CVEs of the selection by severity and exploitability, one row per CVE exploited "
                  "first, and where the selected CVE is loaded. **Show** switches between loaded and all CVEs."),
             0, 0, 24, 2),
            (cves_donut(), 0, 2, 5, 6), (donut_legend("Per severity", cves_donut(), SEV_LEGEND), 5, 2, 3, 6),
            (exploitability_tiles(), 8, 2, 16, 6),
            (cves_table(), 0, 8, 24, 13), (loaded_where_table(), 0, 21, 24, 13)]


def images_table():
    w, refs = with_views("rv", "va", "w", "i", cols={"rv": ("digest", "cve", "severity", "fix_state")})
    sev_counts = ", ".join(f"SUM(CASE WHEN sevr = {r} THEN 1 ELSE 0 END) AS {c}" for r, c in ((3, "c"), (2, "h"), (1, "m")))
    s = f"""{w}, ac AS (SELECT digest, cve, MAX({sev_rank('severity')}) AS sevr,
    MAX(CASE WHEN fix_state = 'fixed' THEN 1 ELSE 0 END) AS fixed FROM va GROUP BY digest, cve),
lc AS (SELECT digest, cve, MAX({sev_rank('severity')}) AS sevr,
    MAX(CASE WHEN fix_state = 'fixed' THEN 1 ELSE 0 END) AS fixed FROM rv GROUP BY digest, cve),
a1 AS (SELECT digest, COUNT(*) AS n, SUM(fixed) AS fixable, {sev_counts} FROM ac GROUP BY digest),
l1 AS (SELECT digest, COUNT(*) AS n, SUM(fixed) AS fixable, {sev_counts} FROM lc GROUP BY digest),
wl AS (SELECT digest, COUNT(DISTINCT CONCAT(namespace, '/', workload)) AS n FROM w GROUP BY digest),
im AS (SELECT DISTINCT image, tag, digest FROM i)
SELECT {image_ref("im")} AS Image, im.image AS img, SUBSTRING(im.digest, 8, 12) AS Digest,
  {sev_bar("COALESCE(l1.c, 0)", "COALESCE(l1.h, 0)", "COALESCE(l1.m, 0)")} AS Loaded,
  {sev_bar("a1.c", "a1.h", "a1.m", solid=False)} AS `All`,
  CASE WHEN '$show' = 'all' THEN a1.fixable ELSE COALESCE(l1.fixable, 0) END AS Fixable,
  COALESCE(wl.n, 0) AS Workloads
FROM a1 JOIN im ON im.digest = a1.digest LEFT JOIN l1 ON l1.digest = a1.digest LEFT JOIN wl ON wl.digest = a1.digest
ORDER BY COALESCE(l1.c, 0) DESC, COALESCE(l1.h, 0) DESC, a1.c DESC, {image_ref("im")}"""
    # Fixable follows Show, as on the Workloads table: the loaded CVEs with a fix, or all (it always counted all
    # here until 2026-11-14, so the same image showed 4 here and 3 there with Show loaded).
    cols = ["Loaded", "All"]
    return table("Images", "One row per image running in the selected workloads with at least one CVE. Loaded: unique "
                 "critical (purple), high (red) and medium (orange) CVEs a workload loads at runtime; All: every CVE "
                 "in the image. Fixable: CVEs with a fixed version, following Show (loaded, or all). Click an "
                 "image to list its findings below.",
                 refs + [sql(s)],
                 html(*cols) + hide("img") + [dlink("Image", "Images", image=fld("img"))] + [width(c, 150) for c in cols]
                 + [width("Digest", 120), width("Fixable", 80), width("Workloads", 110)],
                 "No CVEs match")


def not_scanned_table():
    w, refs = with_views("u")
    s = f"""{w}
SELECT namespace AS Namespace, workload AS Workload, container AS Container, image AS Image
FROM u ORDER BY namespace, workload, container"""
    return table("Not scanned", "Running containers (Deployments, StatefulSets, DaemonSets) whose image has no "
                 "Kubescape scan at all: nothing on this dashboard counts them. Usually a namespace Kubescape skips "
                 "(kube-system) or an image it cannot pull; check the kubevuln log.", refs + [sql(s)],
                 [dlink("Workload", "Workloads", namespace=fld("Namespace"), workload=fld("Workload")),
                  width("Namespace", 175), width("Container", 190)], "Every running image is scanned")


def findings_table():
    w, refs = with_views("rv", "v", "e", "k", "n")
    s = f"""{w}, {FIX_CVE}, f AS (SELECT DISTINCT v.image, v.tag, v.digest, v.cve, v.severity, v.package, v.version, v.fixed_version,
    v.fix_state, CASE WHEN rl.cve IS NULL THEN 0 ELSE 1 END AS rel, CASE WHEN k.cve IS NULL THEN 0 ELSE 1 END AS kev,
    COALESCE(k.kx, 0) AS kx, COALESCE(e.epss, -1) AS epss, CASE WHEN n.cve IS NULL THEN 0 ELSE 1 END AS is_new
  FROM (SELECT image, tag, digest, cve, severity, package, version, fixed_version, fix_state FROM rv
    WHERE '$show' = 'relevant' UNION SELECT image, tag, digest, cve, severity, package, version, fixed_version,
    fix_state FROM v) AS v
  LEFT JOIN (SELECT DISTINCT digest, cve, package, version FROM rv) AS rl ON rl.digest = v.digest
    AND rl.cve = v.cve AND rl.package = v.package AND rl.version = v.version
  LEFT JOIN k ON k.cve = v.cve LEFT JOIN e ON e.cve = v.cve
  LEFT JOIN n ON n.digest = v.digest AND n.cve = v.cve AND n.package = v.package AND n.version = v.version)
SELECT {image_ref("f")} AS Image, f.severity AS Severity, f.cve AS CVE,
  CASE WHEN f.epss >= 0 THEN f.epss END AS EPSS,
  CONCAT(CASE WHEN '$show' = 'all' AND f.rel = 1 THEN {chip('loaded', AMBER)} ELSE '' END,
    CASE WHEN f.kev = 1 THEN {kev_chip('f.kx')} ELSE '' END,
    CASE WHEN f.is_new = 1 THEN {chip('new', NEUTRAL)} ELSE '' END) AS Context,
  {fix_block("f.package", "f.version", "f.fix_state", "COALESCE(fx.fv, f.fixed_version)")} AS Fix
FROM f {fx_join("f")} WHERE '$show' = 'all' OR f.rel = 1
ORDER BY f.rel DESC, f.kev DESC, f.epss DESC, {sev_rank('f.severity')} DESC, f.cve"""
    # The loaded chip only says something with Show all (with Show loaded every row is loaded).
    return table("Findings of the selected images", "The CVEs of the selected image(s) (following Show), loaded ones "
                 "first. loaded (Show all only): a workload loads the package at runtime; new: not there 24 hours "
                 "ago. A CVE can appear twice when Grype rates it differently per package.", refs + [sql(s)],
                 html("Fix", "Context") + [sev_pill("Severity"), EPSS_COLUMN, dlink("CVE", "CVEs", cve=fld("CVE"))]
                 + [width("CVE", 190), width("EPSS", 75), width("Context", 200)],
                 f"No CVEs match ({NEED_SELECTION})")


def images():
    return [(text("**Images**: one row per image running in the selected workloads. Click an image to select it: below "
                  "you then see how to fix it (the package upgrades) and all its findings."), 0, 0, 24, 2),
            (images_table(), 0, 2, 24, 12),
            (upgrades_table("Upgrades for the selected images", "Package bumps for the selected images: how to fix "
                            "their CVEs."), 0, 14, 24, 10),
            (findings_table(), 0, 24, 24, 14), (not_scanned_table(), 0, 38, 24, 7)]


# SQL: the CVE of a row counts for KEV, EPSS and Fixable. They follow Show like the rows do: with Show all a row that
# is only there for a CVE nothing loads said nothing about it (seen 2027-01-01 on the Workloads table: a critical on
# both exploited lists, in the image and not loaded). {}: the alias of the loaded CVEs.
SHOWN = "('$show' = 'all' OR {}.cve IS NOT NULL)"


def upgrades_table(title="Upgrades", desc="Every package bump that clears CVEs in the images of the selected "
                   "workloads (following Show: with Show relevant only bumps that clear a loaded CVE)."):
    """One row per image, package and installed version with a fix, the CVEs it clears
    as severity bars, riskiest first."""
    w, refs = with_views("rv", "vf", "w", "e", "k", "x", fixed=True,
                         cols={"rv": ("digest", "cve", "package", "version", "fix_state")})
    sevs = (("c", 3), ("h", 2), ("m", 1))
    loaded = ", ".join(f"SUM(CASE WHEN ul.cve IS NOT NULL AND ua.sevr = {r} THEN 1 ELSE 0 END) AS l{c}" for c, r in sevs)
    every = ", ".join(f"SUM(CASE WHEN ua.sevr = {r} THEN 1 ELSE 0 END) AS a{c}" for c, r in sevs)
    # CTE names must differ from the fact refIds (SQL names are case-insensitive): no pk, pv, px, ...
    s = f"""{w}, {FIX_TARGET},
wd AS (SELECT DISTINCT digest FROM w),
ua AS (SELECT v.image, v.tag, v.digest, v.package, v.version, v.cve, MAX({sev_rank('v.severity')}) AS sevr
  FROM vf AS v JOIN wd ON wd.digest = v.digest
  GROUP BY v.image, v.tag, v.digest, v.package, v.version, v.cve),
ul AS (SELECT DISTINCT digest, package, version, cve FROM rv WHERE fix_state = 'fixed'),
uc AS (SELECT ua.image, ua.tag, ua.digest, ua.package, ua.version, {loaded}, COUNT(ul.cve) AS lt, {every},
    COUNT(*) AS alln, COUNT(DISTINCT CASE WHEN {SHOWN.format("ul")} AND k.cve IS NOT NULL THEN ua.cve END) AS kev,
    MAX(CASE WHEN {SHOWN.format("ul")} THEN COALESCE(e.epss, -1) ELSE -1 END) AS epss
  FROM ua LEFT JOIN ul ON ul.digest = ua.digest AND ul.package = ua.package AND ul.version = ua.version
    AND ul.cve = ua.cve
  LEFT JOIN k ON k.cve = ua.cve LEFT JOIN e ON e.cve = ua.cve
  GROUP BY ua.image, ua.tag, ua.digest, ua.package, ua.version),
acc AS (SELECT namespace, workload, MAX({ACCESS_RANK}) AS a FROM x GROUP BY namespace, workload),
dw AS (SELECT w.digest, COUNT(DISTINCT CONCAT(w.namespace, '/', w.workload)) AS n, MAX(COALESCE(acc.a, 0)) AS a
  FROM w LEFT JOIN acc ON acc.namespace = w.namespace AND acc.workload = w.workload GROUP BY w.digest)
SELECT {image_ref("uc")} AS Image, uc.image AS img,
  {fix_block("uc.package", "uc.version", "'fixed'", "COALESCE(tgt.target, '?')")} AS Fix,
  {sev_bar("uc.lc", "uc.lh", "uc.lm")} AS `Clears (loaded)`,
  {sev_bar("uc.ac", "uc.ah", "uc.am", solid=False)} AS `Clears (all)`,
  CASE WHEN uc.kev > 0 THEN {chip_sql("CONCAT('KEV ×', uc.kev)", RED)} ELSE '' END AS KEV,
  CASE WHEN uc.epss >= 0 THEN uc.epss END AS EPSS,
  {access_chip("dw.a")} AS Exposure, dw.n AS Workloads
FROM uc JOIN dw ON dw.digest = uc.digest
LEFT JOIN tgt ON tgt.digest = uc.digest AND tgt.package = uc.package AND tgt.version = uc.version
WHERE '$show' = 'all' OR uc.lt > 0
ORDER BY uc.kev DESC, uc.lc DESC, uc.lt DESC, uc.alln DESC, dw.a DESC, Image, uc.package"""
    cols = ["Clears (loaded)", "Clears (all)"]
    return table(title, desc + " Fix: the installed version and the lowest version that fixes all CVEs of that "
                 "package version (a fixed package version does not mean the image has a release with it yet). "
                 "Clears: the unique critical (purple), high (red) and medium (orange) CVEs the bump removes, loaded "
                 "at runtime (solid) and all (tinted). KEV: CVEs it clears that are on CISA's KEV catalog or ENISA's "
                 "exploited list. EPSS: the highest EPSS among the CVEs it clears. Both follow Show: of the loaded "
                 "CVEs, or of all. Exposure: the "
                 "most open way in to the workloads running the image. KEV first, then loaded criticals.",
                 refs + [sql(s)],
                 html("Fix", "KEV", "Exposure", *cols) + hide("img")
                 + [dlink("Image", "Images", image=fld("img")), by("EPSS", *EPSS_COLUMN["properties"])]
                 + [width("KEV", 85), width("EPSS", 105), width("Exposure", 105), width("Workloads", 100)]
                 + [width(c, 150) for c in cols], "Nothing to upgrade")


def by_package_table():
    """One row per package over all images: a base image or a shared dependency (Go stdlib, golang.org/x/net) shows
    up once with the number of images it is in, so one bump that fixes many images stands out."""
    w, refs = with_views("rv", "vf", "w", "k", fixed=True, cols={
        "rv": ("cve", "package", "fix_state"),
        "vf": ("digest", "cve", "severity", "package", "version", "fixed_version")})
    sevs = (("c", 3), ("h", 2), ("m", 1))
    loaded = ", ".join(f"SUM(CASE WHEN bl.cve IS NOT NULL AND bv.sevr = {r} THEN 1 ELSE 0 END) AS l{c}" for c, r in sevs)
    every = ", ".join(f"SUM(CASE WHEN bv.sevr = {r} THEN 1 ELSE 0 END) AS a{c}" for c, r in sevs)
    # CTE names must differ from the fact refIds (SQL names are case-insensitive), hence the b prefix.
    s = f"""{w}, {FIX_TARGET},
bt AS (SELECT package, target, ROW_NUMBER() OVER (PARTITION BY package ORDER BY fkey DESC) AS rn3 FROM tgt),
bd AS (SELECT DISTINCT digest FROM w),
ba AS (SELECT v.package, v.version, v.digest, v.cve, MAX({sev_rank('v.severity')}) AS sevr
  FROM vf AS v JOIN bd ON bd.digest = v.digest GROUP BY v.package, v.version, v.digest, v.cve),
bv AS (SELECT package, cve, MAX(sevr) AS sevr FROM ba GROUP BY package, cve),
bl AS (SELECT DISTINCT package, cve FROM rv WHERE fix_state = 'fixed'),
bc AS (SELECT bv.package, {loaded}, COUNT(bl.cve) AS lt, {every},
    COUNT(DISTINCT CASE WHEN {SHOWN.format("bl")} AND k.cve IS NOT NULL THEN bv.cve END) AS kev
  FROM bv LEFT JOIN bl ON bl.package = bv.package AND bl.cve = bv.cve LEFT JOIN k ON k.cve = bv.cve
  GROUP BY bv.package),
bi AS (SELECT package, COUNT(DISTINCT digest) AS imgs, COUNT(DISTINCT version) AS nv, MIN(version) AS v1
  FROM ba GROUP BY package),
bw AS (SELECT q.package, COUNT(DISTINCT CONCAT(w.namespace, '/', w.workload)) AS n
  FROM (SELECT DISTINCT package, digest FROM ba) AS q JOIN w ON w.digest = q.digest GROUP BY q.package)
SELECT {fix_block("bc.package", "CASE WHEN bi.nv = 1 THEN bi.v1 ELSE CONCAT(bi.nv, ' versions') END", "'fixed'",
                  "COALESCE(bt.target, '?')")} AS Fix,
  bi.imgs AS Images, bw.n AS Workloads,
  {sev_bar("bc.lc", "bc.lh", "bc.lm")} AS `Clears (loaded)`,
  {sev_bar("bc.ac", "bc.ah", "bc.am", solid=False)} AS `Clears (all)`,
  CASE WHEN bc.kev > 0 THEN {chip_sql("CONCAT('KEV ×', bc.kev)", RED)} ELSE '' END AS KEV
FROM bc JOIN bi ON bi.package = bc.package JOIN bw ON bw.package = bc.package
LEFT JOIN bt ON bt.package = bc.package AND bt.rn3 = 1
WHERE '$show' = 'all' OR bc.lt > 0
ORDER BY bc.kev DESC, bc.lc DESC, bc.lt DESC, bi.imgs DESC, bc.package"""
    cols = ["Clears (loaded)", "Clears (all)"]
    return table("By package", "The same bumps per package over all images of the selection (following Show), for "
                 "a dependency or base image layer that many images share: one fix, many images. Fix: the package, "
                 "the installed version (or how many versions) and the highest of the per-image fixed versions. "
                 "Images and Workloads: where the package is installed with a fix available. Clears: the unique "
                 "critical, high and medium CVEs, loaded (solid) and all (tinted). KEV: CVEs on CISA's KEV "
                 "catalog or ENISA's exploited list it clears, following Show. KEV first, then loaded criticals.",
                 refs + [sql(s)], html("Fix", "KEV", *cols)
                 + [width("Images", 90), width("Workloads", 100), width("KEV", 85)] + [width(c, 150) for c in cols],
                 "Nothing to upgrade")


# Per CVE of the selection (following Show): whether any of its packages has a fixed version.
FIXABLE_CVES = f"""sc AS ({SHOWN_CVES}),
cf AS (SELECT cve, MAX({sev_rank('severity')}) AS sevr, MAX(CASE WHEN fix_state = 'fixed' THEN 1 ELSE 0 END) AS fixed
  FROM sc GROUP BY cve)"""


def fixable_donut():
    w, refs = with_views("rv", "v", "w")
    s = f"""{w}, {FIXABLE_CVES}
SELECT SUM(CASE WHEN sevr = 3 THEN 1 ELSE 0 END) AS Critical, SUM(CASE WHEN sevr = 2 THEN 1 ELSE 0 END) AS High,
  SUM(CASE WHEN sevr = 1 THEN 1 ELSE 0 END) AS Medium FROM cf WHERE fixed = 1 HAVING COUNT(*) > 0"""
    p = severity_donut()
    p.update({"title": "Fixable CVEs by severity", "description": "Unique CVEs of the selection with a fixed "
              "version, per severity, following Show (loaded or all).", "targets": refs + [sql(s)]})
    p["fieldConfig"]["defaults"]["noValue"] = f"No CVEs with a fix in the selection ({NEED_SELECTION})"
    return p


COVERAGE = ("CONCAT({row}, '<div style=\"height:8px;border-radius:4px;margin:8px 12px 0;background:" + NEUTRAL
            + "33\"><div style=\"height:8px;border-radius:4px;background:" + FIX_C
            + ";width:', CASE WHEN t.n = 0 THEN 0 ELSE FLOOR(t.f * 100 / t.n) END, '%\"></div></div>')")


def fix_coverage():
    w, refs = with_views("rv", "v", "w", "k")
    row = tiles((FIX_C, "t.f", "with a fix", "t.n"), (RED, "t.kf", "KEV with a fix", "t.kv"),
                ("inherit", "b.bumps", "bumps in ', b.imgs, ' images", None),
                (AMBER, "t.cnf", "critical without a fix", None))
    s = f"""{w}, {FIXABLE_CVES},
t AS (SELECT COUNT(*) AS n, COALESCE(SUM(cf.fixed), 0) AS f,
    COALESCE(SUM(CASE WHEN cf.sevr = 3 AND cf.fixed = 0 THEN 1 ELSE 0 END), 0) AS cnf,
    COUNT(k.cve) AS kv, COALESCE(SUM(CASE WHEN k.cve IS NOT NULL THEN cf.fixed ELSE 0 END), 0) AS kf
  FROM cf LEFT JOIN k ON k.cve = cf.cve),
b AS (SELECT COUNT(*) AS bumps, COUNT(DISTINCT digest) AS imgs
  FROM (SELECT DISTINCT digest, package, version FROM sc WHERE fix_state = 'fixed') AS q)
SELECT {needs_selection(COVERAGE.format(row=row))} AS Coverage FROM t, b"""
    return table("Fix coverage", "Of the unique CVEs of the selection (following Show): how many have a fixed "
                 "version, how many of those on CISA's KEV catalog or ENISA's exploited list, how many package bumps "
                 "(in how many images) fix "
                 "them, and how many criticals have no fix yet. The bar is the share with a fix.",
                 refs + [PV_SHOWN, sql(s)], html("Coverage"), "No CVEs", header=False)


def no_fix_table():
    w, refs = with_views("rv", "v", "w", "e", "k", "x")
    s = f"""{w}, sc AS ({SHOWN_CVES}),
acc AS (SELECT namespace, workload, MAX({ACCESS_RANK}) AS a FROM x GROUP BY namespace, workload),
nf AS (SELECT sc.cve, sc.package, sc.version, MAX({sev_rank('sc.severity')}) AS sevr,
    COUNT(DISTINCT CONCAT(sc.namespace, '/', sc.workload)) AS n, MIN(CONCAT(sc.namespace, '/', sc.workload)) AS fw,
    MAX(COALESCE(acc.a, 0)) AS a
  FROM sc LEFT JOIN acc ON acc.namespace = sc.namespace AND acc.workload = sc.workload
  WHERE sc.fix_state <> 'fixed' AND sc.severity IN ('critical', 'high') GROUP BY sc.cve, sc.package, sc.version)
SELECT CASE nf.sevr WHEN 3 THEN 'critical' ELSE 'high' END AS sev, nf.cve AS CVE,
  CASE WHEN k.cve IS NULL THEN '' ELSE {kev_chip('k.kx')} END AS KEV,
  CASE WHEN e.epss >= 0 THEN e.epss END AS EPSS,
  {fix_block("nf.package", "nf.version", "''", "''")} AS Package,
  {access_chip("nf.a")} AS Exposure,
  CONCAT(nf.fw, CASE WHEN nf.n > 1 THEN CONCAT(' +', nf.n - 1) ELSE '' END) AS Workloads,
  SUBSTRING_INDEX(nf.fw, '/', 1) AS ns, SUBSTRING_INDEX(nf.fw, '/', -1) AS wl
FROM nf LEFT JOIN k ON k.cve = nf.cve LEFT JOIN e ON e.cve = nf.cve
ORDER BY CASE WHEN k.cve IS NULL THEN 0 ELSE 1 END DESC, nf.sevr DESC, nf.a DESC, COALESCE(e.epss, -1) DESC, nf.cve"""
    return table("No fix yet", "Critical and high CVEs of the selection (following Show) without a fixed version: "
                 "there is nothing to bump. Mitigate (limit exposure, drop the package) or wait for a fix; the "
                 "VulnerabilityRelevantCriticalUnfixed info alert tracks the loaded criticals. KEV first, then "
                 "severity, then exposure. Workloads: the first one and how many more; click it to open it.",
                 refs + [sql(s)],
                 html("Package", "KEV", "Exposure") + hide("ns", "wl")
                 + [SEV_STRIPE, EPSS_COLUMN, dlink("CVE", "CVEs", cve=fld("CVE")),
                    dlink("Workloads", "Workloads", namespace=fld("ns"), workload=fld("wl"))]
                 + [width("CVE", 190), width("KEV", 205), width("EPSS", 75), width("Exposure", 105)],
                 f"Every critical and high CVE has a fix ({NEED_SELECTION})")


def upgrades():
    return [(text("**Upgrades**: how much of the selection a package bump can fix, the bumps riskiest first, the same "
                  "bumps per package over all images, and the "
                  "critical and high CVEs that no bump fixes yet. **Show** switches between loaded and all CVEs."),
             0, 0, 24, 2),
            (fixable_donut(), 0, 2, 5, 6), (donut_legend("Fixable per severity", fixable_donut(), SEV_LEGEND), 5, 2, 3, 6),
            (fix_coverage(), 8, 2, 16, 6),
            (upgrades_table(), 0, 8, 24, 14), (by_package_table(), 0, 22, 24, 10), (no_fix_table(), 0, 32, 24, 10)]


ACCESS_COLORS = {"Public": EXPOSURE_C, "Restricted": "#C0D8FF", "Unknown": NEUTRAL}


def access_donut():
    w, refs = with_views("x")
    s = f"""{w}, acc AS (SELECT namespace, workload, MAX({ACCESS_RANK}) AS a FROM x GROUP BY namespace, workload)
SELECT COALESCE(SUM(CASE WHEN a = 3 THEN 1 ELSE 0 END), 0) AS Public,
  COALESCE(SUM(CASE WHEN a = 2 THEN 1 ELSE 0 END), 0) AS Restricted,
  COALESCE(SUM(CASE WHEN a = 1 THEN 1 ELSE 0 END), 0) AS Unknown FROM acc HAVING COUNT(*) > 0"""
    p = severity_donut()
    p.update({"title": "Exposed workloads by access", "targets": refs + [sql(s)],
              "description": "Selected workloads reachable from outside the cluster, by their most open entry point. "
                             "public: the load balancer has no source IP filter; restricted: it has one (the internal "
                             "gateways); unknown: a NodePort, or no load balancer found for the address."})
    p["fieldConfig"]["overrides"] = [by(n, {"id": "color", "value": {"mode": "fixed", "fixedColor": c}})
                                     for n, c in ACCESS_COLORS.items()]
    # No row when nothing is exposed (HAVING above): an empty ring and a legend of zeros would read as broken.
    p["fieldConfig"]["defaults"]["noValue"] = "Not exposed: no selected workload can be reached from outside"
    return p


# Per exposed workload: its most open access, entry points and the CVEs it loads.
EXPOSED_RV = ("namespace", "workload", "cve", "severity", "fix_state")
EXPOSED_ROWS = f"""acc AS (SELECT namespace, workload, MAX({ACCESS_RANK}) AS a, COUNT(*) AS n,
    MIN(CASE WHEN hostname = '' THEN via ELSE hostname END) AS ep FROM x GROUP BY namespace, workload),
lc AS (SELECT rv.namespace, rv.workload, rv.cve, MAX({sev_rank('rv.severity')}) AS sevr,
    MAX(CASE WHEN rv.fix_state = 'fixed' THEN 1 ELSE 0 END) AS fixed FROM rv GROUP BY rv.namespace, rv.workload, rv.cve),
ln AS (SELECT lc.namespace, lc.workload, SUM(CASE WHEN sevr = 3 THEN 1 ELSE 0 END) AS c,
    SUM(CASE WHEN sevr = 2 THEN 1 ELSE 0 END) AS h, SUM(CASE WHEN sevr = 1 THEN 1 ELSE 0 END) AS m,
    SUM(fixed) AS fixable, COUNT(DISTINCT CASE WHEN k.cve IS NOT NULL THEN lc.cve END) AS kev,
    MAX(COALESCE(e.epss, -1)) AS epss
  FROM lc LEFT JOIN k ON k.cve = lc.cve LEFT JOIN e ON e.cve = lc.cve GROUP BY lc.namespace, lc.workload),
xr AS (SELECT acc.*, COALESCE(ln.c, 0) AS c, COALESCE(ln.h, 0) AS h, COALESCE(ln.m, 0) AS m,
    COALESCE(ln.fixable, 0) AS fixable, COALESCE(ln.kev, 0) AS kev, COALESCE(ln.epss, -1) AS epss
  FROM acc LEFT JOIN ln ON ln.namespace = acc.namespace AND ln.workload = acc.workload)"""


def exposure_risk():
    w, refs = with_views("rv", "w", "e", "k", "x", cols={"rv": EXPOSED_RV})
    row = tiles((EXPOSURE_C, "t.n", "workloads exposed", "a.n"), (RED, "t.kev", "with a loaded KEV", None),
                (RED, "t.crit", "with a loaded critical", None),
                (AMBER, "t.hi", f"with EPSS ≥ {round(EPSS_MIN * 100)}%", None))
    s = f"""{w}, {EXPOSED_ROWS},
t AS (SELECT COUNT(*) AS n, COALESCE(SUM(CASE WHEN kev > 0 THEN 1 ELSE 0 END), 0) AS kev,
    COALESCE(SUM(CASE WHEN c > 0 THEN 1 ELSE 0 END), 0) AS crit,
    COALESCE(SUM(CASE WHEN epss >= {EPSS_MIN} THEN 1 ELSE 0 END), 0) AS hi FROM xr),
a AS (SELECT COUNT(DISTINCT CONCAT(namespace, '/', workload)) AS n FROM w)
SELECT CONCAT({row}, '<div style="font-size:12px;margin:8px 12px 0;color:',
  CASE WHEN t.n = 0 THEN '{FIX_C}">{SHIELD_OK_SMALL}No workload can be reached from outside the cluster.'
  ELSE '{NEUTRAL}">A loaded KEV or critical behind an entry point fires an alert.' END, '</div>') AS Risk
FROM t, a"""
    return table("Risk behind the entry points", "Of the selected workloads: how many can be reached from outside "
                 "the cluster, and how many of those load a CVE on CISA's KEV catalog or ENISA's exploited list "
                 "(VulnerabilityRelevantKEVPublic or ...KEVRestricted), a critical CVE "
                 "(VulnerabilityRelevantCriticalPublic or ...CriticalRestricted) or a CVE with an EPSS of 10% or "
                 "more.",
                 refs + [sql(s)], html("Risk"), "No workloads", header=False)


def exposed_workloads_table():
    w, refs = with_views("rv", "e", "k", "x", cols={"rv": EXPOSED_RV})
    s = f"""{w}, {EXPOSED_ROWS}
SELECT namespace AS Namespace, workload AS Workload, {access_chip("a")} AS Access,
  CONCAT(ep, CASE WHEN n > 1 THEN CONCAT(' +', n - 1) ELSE '' END) AS `Entry points`,
  {sev_bar("c", "h", "m")} AS Loaded,
  CASE WHEN kev > 0 THEN {chip_sql("CONCAT('KEV ×', kev)", RED)} ELSE '' END AS KEV,
  CASE WHEN epss >= 0 THEN epss END AS EPSS, fixable AS Fixable
FROM xr ORDER BY CASE WHEN kev > 0 THEN 1 ELSE 0 END DESC, c DESC, CASE WHEN epss >= {EPSS_MIN} THEN 1 ELSE 0 END DESC,
  a DESC, h DESC, namespace, workload"""
    return table("Exposed workloads", "One row per selected workload that can be reached from outside the cluster, "
                 "riskiest first: a loaded KEV CVE, loaded criticals, an EPSS of 10% or more, the most open access, loaded highs. "
                 "Entry points: the first hostname (or the Service type without one) and how many more. Loaded: "
                 "unique critical (purple), high (red) and medium (orange) CVEs it loads at runtime. KEV: its loaded CVEs on the KEV list. "
                 "EPSS: the highest EPSS among its loaded CVEs. Fixable: loaded CVEs with a fixed version. Click a workload to open it.",
                 refs + [sql(s)],
                 html("Access", "Loaded", "KEV")
                 + [dlink("Workload", "Workloads", namespace=fld("Namespace"), workload=fld("Workload")),
                    by("EPSS", *EPSS_COLUMN["properties"])]
                 + [width("Namespace", 175), width("Access", 105), width("Loaded", 150), width("KEV", 85),
                    width("EPSS", 105), width("Fixable", 75)], "No exposed workloads")


def entry_points_table():
    w, refs = with_views("x")
    s = f"""{w}
SELECT CONCAT(namespace, '/', workload) AS Workload, namespace AS ns, workload AS wl, via AS Via, gateway AS Gateway,
  hostname AS Hostname, {access_chip(ACCESS_RANK)} AS Access
FROM x ORDER BY {ACCESS_RANK} DESC, namespace, workload, via, hostname"""
    return table("Entry points", "Every way into a selected workload: a Gateway API route, an Ingress or a "
                 "LoadBalancer or NodePort Service. Public first. Click a workload to open it on the Workloads tab, a "
                 "hostname to open the site.", refs + [sql(s)],
                 html("Access") + hide("ns", "wl")
                 + [dlink("Workload", "Workloads", namespace=fld("ns"), workload=fld("wl")),
                    by("Hostname", {"id": "links", "value": [{"title": "Open the site", "targetBlank": True,
                                                               "url": "https://${__value.raw}"}]})]
                 + [width("Access", 110)], "No exposed workloads")


def exposure():
    return [(text("**Exposure**: how many of the selected workloads can be reached from outside the cluster, what "
                  "they load behind their entry points, riskiest first, and every entry point."), 0, 0, 24, 2),
            (access_donut(), 0, 2, 5, 6), (donut_legend("Per access", access_donut(), ACCESS_COLORS), 5, 2, 3, 6),
            (exposure_risk(), 8, 2, 16, 6),
            (exposed_workloads_table(), 0, 8, 24, 10), (entry_points_table(), 0, 18, 24, 10)]


def img_sev(s):
    """CVEs of one severity in the images running in the selected workloads."""
    return (f"max by (cluster, {', '.join(VULN_LABELS)}) (kubescape_image_vulnerability{{{C}, severity=\"{s}\", "
            f'severity=~"$severity", image=~"$image", cve=~"$cve"}} and on (cluster, digest) {WLD})')


def rel_sev(s):
    """The loaded CVEs of one severity, from the recording rule: it has the severity and the image as labels and
    only the running containers. Joining the exporter's series here, per day over 30 days, read every series that
    existed in that month (77,000 relevant and 67,000 image series on a cluster with 6,500 and 13,000 now: each
    rollout and each exporter restart makes new ones), and the panel timed out after 30 seconds (2027-01-01)."""
    return f'{RV_METRIC}{{{C}, {NS}, {WL}, image=~"$image", cve=~"$cve", severity="{s}", severity=~"$severity"}}'


def sev_colors(*names):
    return [by(n, {"id": "color", "value": {"mode": "fixed", "fixedColor": SEV[n]}}) for n in names]


def trend_panel(title, desc, targets, overrides=(), bars=False):
    p = trend(title, desc, targets)
    p["fieldConfig"]["overrides"] = list(overrides)
    if bars:
        p["fieldConfig"]["defaults"]["custom"].update({"drawStyle": "bars", "fillOpacity": 85, "lineWidth": 1,
                                                       # "auto" draws a dot on series with few points.
                                                       "showPoints": "never"})
    # Always the last 30 days, whatever the time picker says.
    p["queryOptions"] = {"timeFrom": "30d"}
    return p


def sev_bars(title, desc, count_expr):
    """Unique CVEs per day and severity as stacked bars: medium at the bottom, critical on top."""
    p = trend_panel(title, desc, [dict(target(r, count_expr(sev), sev, instant=False), interval="1d")
                                  for r, sev in (("A", "medium"), ("B", "high"), ("C", "critical"))],
                    sev_colors("critical", "high", "medium"), bars=True)
    p["fieldConfig"]["defaults"]["custom"].update({"stacking": {"mode": "normal", "group": "A"}})
    p["options"]["legend"] = {"displayMode": "table", "placement": "right", "showLegend": True,
                              "calcs": ["lastNotNull"]}
    return p


# label, PromQL age in seconds, red from (seconds), "red after" text: the thresholds of the matching alerts.
AGES = [("EPSS data age", f'time() - max(kubescape_cve_exporter_feed_data_timestamp_seconds{{{C}, feed="epss"}})',
         3 * 86400, "3 days"),
        ("KEV data age", f'time() - max(kubescape_cve_exporter_feed_data_timestamp_seconds{{{C}, feed="kev"}})',
         14 * 86400, "14 days"),
        # The alert fires after an hour plus its for: 15m, so the tile turns red at 75 minutes, not at 60.
        ("Exporter last list", f"time() - max(kubescape_cve_exporter_last_success_timestamp_seconds{{{C}}})",
         3600 + 900, "75 min"),
        ("Last daily scan", f'time() - max(kube_cronjob_status_last_successful_time{{{C}, namespace="kubescape", '
                            'cronjob="kubevuln-scheduler"})', 26 * 3600, "26 hours"),
        ("Feed downloads", f"time() - min(kubescape_cve_exporter_feed_last_success_timestamp_seconds{{{C}}})",
         3 * 86400, "3 days")]


def age_text(v):
    """SQL: an age in seconds as text with one decimal: seconds, minutes, hours (under 2 days) or days."""
    def one(unit, name):
        return f"CONCAT(FLOOR({v} / {unit}), '.', FLOOR(MOD({v}, {unit}) * 10 / {unit}), ' {name}')"
    return (f"CASE WHEN {v} < 120 THEN CONCAT(FLOOR({v}), ' s') WHEN {v} < 3600 THEN CONCAT(FLOOR({v} / 60), ' min') "
            f"WHEN {v} < 172800 THEN {one(3600, 'hours')} ELSE {one(86400, 'days')} END")


def data_health():
    refs = [scalar(f"A{i}", e) for i, (_, e, _, _) in enumerate(AGES)]
    # A sixth tile: running images without any Kubescape scan (count of distinct digests; 0 when none).
    u = len(AGES)
    refs.append(scalar(f"A{u}", f"count(count by (image, digest) ({FACTS['PU'][1]})) or vector(0)"))
    cells = []
    for i, (label, _, red, red_text) in enumerate(AGES):
        v = f"a{i}.v"
        cells.append(f"'<div style=\"width:16%;padding:6px 12px\"><div style=\"font-size:13px\">{label}</div>"
                     f"<div style=\"font-size:26px;font-weight:600;color:', CASE WHEN {v} < 0 THEN '{NEUTRAL}' "
                     f"WHEN {v} >= {red} THEN '{RED}' ELSE '{FIX_C}' END, '\">', CASE WHEN {v} < 0 THEN 'no data' "
                     f"ELSE {age_text(v)} END, '</div><div style=\"font-size:12px;color:{NEUTRAL}\">red after "
                     f"{red_text}</div></div>'")
    v = f"a{u}.v"
    cells.append(f"'<div style=\"width:20%;padding:6px 12px\"><div style=\"font-size:13px\">Images not scanned</div>"
                 f"<div style=\"font-size:26px;font-weight:600;color:', CASE WHEN {v} < 0 THEN '{NEUTRAL}' "
                 f"WHEN {v} > 0 THEN '{RED}' ELSE '{FIX_C}' END, '\">', CASE WHEN {v} < 0 THEN 'no data' "
                 f"ELSE CAST({v} AS SIGNED) END, '</div><div style=\"font-size:12px;color:{NEUTRAL}\">running "
                 f"images without a scan, Images tab</div></div>'")
    # Derived tables, not scalar subqueries: many scalar subqueries in one SELECT trip Grafana's SQL engine.
    s = ("SELECT CONCAT('<div style=\"display:flex\">', " + ", ".join(cells) + ", '</div>') AS Health FROM "
         + ", ".join(f"(SELECT __value__ AS v FROM A{i}) AS a{i}" for i in range(u + 1)))
    return table("Data health", "How old the data behind this dashboard is, red once the matching alert fires. EPSS "
                 "(FIRST, daily) and KEV (CISA, a few times a week): when the publisher released the data the exporter "
                 "has (KubescapeCveFeedDataOld); ENISA's exploited list has no such date. Exporter last list: "
                 "KubescapeCveExporterFailing. Last daily scan: the "
                 "kubevuln-scheduler CronJob (KubescapeDailyScanMissing). Feed downloads: the oldest successful feed "
                 "download (KubescapeCveFeedStale). Images not scanned: running images without any Kubescape scan, "
                 "which no other panel counts (no alert; the Images tab lists them).", refs + [sql(s)], html("Health"),
                 "no data", header=False)


# Shades per severity, darkest (medium) at the bottom of a stack: new in orange, resolved in green.
def new_resolved():
    """Unique loaded CVEs that appeared (orange) or disappeared (green) per day, side by side. On the finding
    series: it has the severity as a label (of now for new, of a day ago for resolved) and few series, so a month
    of it is cheap. On the relevant and the image series this panel took 40 seconds on a real cluster (2027-01-01).
    Days from before the exporter served findings have no bar."""
    # offset only applies to a selector: compare the findings themselves, now and a day ago.
    finding = f'kubescape_workload_finding{{{C}, {NS}, {WL}, cve=~"$cve"}}'
    finding_f = finding.replace("}", ', severity=~"$severity"}')

    # A window a day ago as the baseline (WINDOW; a scrape gap would otherwise mark every CVE new or resolved).
    def cves(selector, ago=False):
        return f"count by (cve) ({f'max_over_time({selector}[{WINDOW}] offset 1d)' if ago else selector})"
    now, ago = cves(finding), cves(finding, ago=True)
    # Only against a baseline: without data a day ago (the first day) everything would be new, and without data now
    # (exporter down) everything resolved. barAlignment puts new left of the day and resolved right of it.
    series = (("A", "new", f"count({cves(finding_f)} unless {ago}) and on () count({ago})", AMBER, -1),
              ("B", "resolved", f"count({cves(finding_f, ago=True)} unless {now}) and on () count({now})", FIX_C, 1))
    p = trend_panel("New and resolved per day", "Unique loaded CVEs that appeared (orange) or disappeared (green) in "
                    "the selected workloads, per day. New: after a rescan with a newer Grype database or a new image; "
                    "resolved: after an update or when a workload is gone. Only days with data the day before, and "
                    "none from before the exporter served findings.",
                    [dict(target(r, e, n, instant=False), interval="1d") for r, n, e, _, _ in series],
                    [by(n, {"id": "color", "value": {"mode": "fixed", "fixedColor": c}},
                        {"id": "custom.barAlignment", "value": al}) for _, n, _, c, al in series], bars=True)
    p["fieldConfig"]["defaults"]["custom"].update({"barWidthFactor": 0.4})
    # Days without change have no point, so a last value would be misleading: the total over the 30 days.
    p["options"]["legend"] = {"displayMode": "table", "placement": "right", "showLegend": True, "calcs": ["sum"]}
    return p


def trends():
    return [(text("**Trends and data**: how fresh the data behind this dashboard is, and the CVEs of the selected "
                  "workloads per day over the last 30 days, whatever the time picker says."), 0, 0, 24, 2),
            (data_health(), 0, 2, 24, 4),
            (sev_bars("Loaded CVEs, last 30 days", "Unique critical (purple), high (red) and medium (orange) CVEs "
                      "loaded at runtime in the selected workloads, per day. Drops after an image update, or when "
                      "storage cleans up the scan of a workload instance that is gone.",
                      lambda sev: f"count(count by (cve) ({rel_sev(sev)}))"), 0, 6, 24, 9),
            (sev_bars("All CVEs in the running images, last 30 days", "Unique critical, high and medium CVEs in the "
                      "images running in the selected workloads, per day, loaded or not. Rises when the Grype "
                      "database learns about new CVEs, drops after image updates.",
                      lambda sev: f"count(count by (cve) ({img_sev(sev)}))"), 0, 15, 12, 8),
            (new_resolved(), 12, 15, 12, 8)]


# --- Changes: what changed in the CVEs since a moment B (README.md, Vulnerabilities, "Changes") ----------------------

def at_b(selector, since="$since"):
    """The series at the comparison moment: over WINDOW, so one scrape gap at B does not make everything new.
    offset only works on a selector."""
    return f"max_over_time({selector}[{WINDOW}] offset {since})"


_WLD_SELECTOR = re.compile(r"((?:kube_pod_container_info|kube_pod_init_container_info|"
                           r"namespace_workload_pod:kube_pod_owner:relabel)\{[^}]*\})")


# Changes reads containers, not init containers: those run briefly at start and load nothing.
WLD_NI = WLD.replace(f"(kube_pod_container_info{{{C}, {NS}}} or kube_pod_init_container_info{{{C}, {NS}}})",
                     f"kube_pod_container_info{{{C}, {NS}}}")


def wld(baseline, since="$since"):
    """WLD without init containers, now or at B (at_b on each of its selectors)."""
    return _WLD_SELECTOR.sub(lambda m_: at_b(m_.group(1), since), WLD_NI) if baseline else WLD_NI


# One change per container and CVE: a CVE in several packages (Debian and Ubuntu split libraries) is one change (seen
# on 2026-11-18: a Cilium bump read "12 new" for 4 CVEs). wk is the workload without a trailing 12-hex revision
# hash: a Crossplane provider's deployment is named after its revision, and a new revision with the same image read as
# a new and a gone workload (seen 2026-11-19: adding a runtimeConfigRef renamed a provider from -fa2928245a44 to
# -9017915ce6ad). ponytail: any workload ending in -<12 hex> is cut; only Crossplane revisions are known to be named
# so. Match on the owner if another kind of workload turns out to end like that.
CH_KEY = ("namespace", "wk", "container", "cve")


def wk(expr):
    return f'label_replace({expr}, "wk", "$1", "workload", "(.+?)(-[0-9a-f]{{12}})?")'


def change_facts(since):
    """Hidden queries for change_rows(): each fact now and at B (refId + B). Not filtered by image: a new image is
    exactly what the comparison has to see. CV holds the image rows of the CVEs whose finding changed."""
    img = f'kubescape_image_vulnerability{{{C}, cve=~"$cve"}}'
    by_ctr = "unless on (cluster, namespace, workload, container)"
    rel_all = f"kubescape_workload_vulnerability_relevant{{{C}, {NS}, {WL}}}"
    # Which CVEs changed is worked out here, on the finding series: one series per loaded CVE of a running container,
    # with the labels a change is made of. A finding that is at one moment and not, with the same labels, at the
    # other is new, gone or changed; only the CVEs of those (and of a deadline that passed since B) go to the SQL,
    # which says what changed and why. Reading every CVE of the running images at both moments took six seconds on a
    # real cluster and 168,000 input cells, above Grafana's default limit (2027-01-02: 8,400 rows per moment, where
    # 5 findings differed).
    # exposed is in the comparison for the exposure rows: they list the loaded CVEs of a workload that became
    # exposed. priority follows from the other labels and digest is left out: the same CVE in a new image is no
    # change.
    # Severity: a finding whose severity matches now or at B, so a re-rating reads as a change, not as new or gone.
    finding = f'kubescape_workload_finding{{{C}, {NS}, {WL}, cve=~"$cve"}}'
    finding_f = finding.replace("}", ', severity=~"$severity"}')
    # On the workload as it is named: a renamed revision (wk) only adds its CVEs to what the SQL looks at.
    same = "cluster, namespace, workload, container, cve, severity, kev, epss_high, fixable, exposed"
    f_now, f_b = finding, at_b(finding, since)
    due = f'kubescape_workload_finding_due_timestamp_seconds{{{C}, {NS}, {WL}, cve=~"$cve"}}'
    periods = {"1d": 86400, "7d": 604800, "28d": 2419200}
    passed = " or ".join(
        f"({due} >= time() - {seconds}"
        + (f" and on () {_vars_are([(since, text)])})" if since.startswith("$") else ")")
        for text, seconds in periods.items() if since.startswith("$") or text == since)
    changed = (f"count by (cluster, cve) (({f_now} unless on ({same}) {f_b}) or ({f_b} unless on ({same}) {f_now}) "
               f"or (({passed}) and {due} < time())) "
               f"and on (cluster, cve) ({finding_f} or {at_b(finding_f, since)})")
    pairs = [
        # Loaded CVEs: the findings (the exporter leaves out the scans of earlier images that storage keeps).
        # At B: not for containers whose current image has no relevancy data yet (the node-agent has not seen it
        # load anything): their CVEs of B would read "not loaded" while nothing is known.
        # ponytail: an image that loads no CVE at all looks the same.
        ("CR", CH_KEY, finding, lambda b: (
            f"{by_ctr} ({WLD_NI} unless on (cluster, namespace, workload, container, digest) {rel_all})" if b else "")),
        # At B: not for containers whose current image has no scan yet: all their CVEs of B would read "fixed".
        ("CW", ("namespace", "workload", "wk", "container", "digest"), None,
         lambda b: f" {by_ctr} ({WLD_NI} unless on (cluster, digest) kubescape_image_info{{{C}}})" if b else ""),
        ("CV", ("digest", "cve", "package", "version", "severity", "fix_state", "fixed_version"), img,
         lambda b: f"and on (cluster, cve) ({changed}) and on (cluster, digest) {wld(b, since)}"),
        ("CK", ("cve",), f'kubescape_cve_kev{{{C}, cve=~"$cve"}}', lambda b: ""),
        ("CE", ("cve",), f'kubescape_cve_epss_score{{{C}, cve=~"$cve"}}', lambda b: ""),
        ("CX", ("namespace", "workload", "access"), f"kubescape_workload_exposure_info{{{C}, {NS}, {WL}}}",
         lambda b: ""),
    ]
    out = []
    for ref, labels, sel, tail in pairs:
        for b in (False, True):
            expr = (wld(b, since) + tail(b)) if sel is None else f"{at_b(sel, since) if b else sel} {tail(b)}".strip()
            if "wk" in labels:
                expr = wk(expr)
            out.append({"refId": ref + ("B" if b else ""), "expr": fb(expr, labels), "format": "table",
                        "instant": True, "range": False, "hide": True})
    # The SLA deadline of every finding now (the value). A deadline that passed between B and now is a change of its
    # own: nothing in the scan data changed, and still an alert started. Only the current series is needed for it.
    due = wk(f'kubescape_workload_finding_due_timestamp_seconds{{{C}, {NS}, {WL}, cve=~"$cve"}}')
    out.append({"refId": "CD", "expr": fb(due, CH_KEY), "format": "table", "instant": True, "range": False,
                "hide": True})
    last = f"kubescape_cve_exporter_last_success_timestamp_seconds{{{C}}}"
    # CAB > 0: the exporter and kube-state-metrics had data at B and the exporter has data now; without one of them
    # every row would read new workload, or fixed. And the exporter served findings at B: one from before that
    # series has nothing to compare with, and every finding would read new.
    # ponytail: a cluster that loaded no CVE at all at B reads "no data" too; count the exporter's build if that
    # ever matters.
    ksm = f"kube_pod_container_info{{{C}}}"
    had = at_b(f"kubescape_workload_finding{{{C}}}", since)
    return out + [scalar("CAB", f"count({at_b(last, since)}) and count({at_b(ksm, since)}) and count({last}) "
                                f"and count({had})"),
                  scalar("CNW", "vector(time())")]


def since_seconds(since_sql):
    return f"CASE {since_sql} WHEN '7d' THEN 604800 WHEN '28d' THEN 2419200 ELSE 86400 END"


def _key(t, cve_t=None):
    """SQL: the change key as one string, so joins compare one column (four column joins cost too many characters)."""
    return "CONCAT(" + ", '|', ".join(f"{cve_t if cve_t and k == 'cve' else t}.{k}" for k in CH_KEY) + ")"


def _keys(a, b):
    return f"{b}.k = {a}.k"


def _side(w, v, ran=False):
    """SQL: one row per container and CVE in its image(s) (container fact w joined with image fact v): first package,
    package count, severity, fix and version. ran (now side): 1 when the container already ran, at B, one of the
    current digests with the CVE; over all current digests, so a rollout with two digests always gives one answer."""
    join = (" LEFT JOIN wbe AS p ON p.namespace = w.namespace AND p.wk = w.wk AND p.container = w.container"
            " AND p.digest = w.digest" if ran else "")
    return (f"SELECT w.namespace, w.workload, w.wk, w.container, v.cve, MIN(v.package) AS package, "
            f"COUNT(DISTINCT v.package) AS np, {_key('w', 'v')} AS k, "
            + ("MAX(CASE WHEN p.digest IS NULL THEN 0 ELSE 1 END)" if ran else "0") + " AS ran, "
            f"MIN(v.version) AS version, MAX({sev_rank('v.severity')}) AS sevr, "
            "MAX(CASE WHEN v.fix_state = 'fixed' THEN 1 ELSE 0 END) AS fix, MIN(COALESCE(v.fixed_version, '')) AS fv "
            f"FROM {w} AS w JOIN {v} AS v ON v.digest = w.digest{join} WHERE v.__value__ >= 0 "
            "GROUP BY w.namespace, w.workload, w.wk, w.container, v.cve")


def _exploitable(t, k, e):
    return f"({t}.sevr = 3 OR {k}.cve IS NOT NULL OR COALESCE({e}.epss, 0) >= {EPSS_MIN})"


def change_rows(since_sql, alert_only):
    """WITH clause (ending in CTE ch) and targets: one row per changed workload container and CVE (of the CVEs
    change_facts() found a changed finding for; only those loaded now or at B) or exposure change. ch columns:
    namespace, workload, container, cve, package, sevr, np (packages), kind (new/attr/resolved/exposure), why
    (REASONS index), kv/ep/sv (KEV, EPSS, severity: 1 up, 2 down), od (its SLA deadline passed since B), alert, grp
    (sort group), expl (newly exploitable), fixav, version, fix, fv, note (exposure: the loaded critical and KEV
    CVEs), l1/l0 (loaded now / at B). Becoming loaded is new and no longer loaded is resolved. Loaded CVEs only,
    whatever Show is set to. No rows without data at B (CAB). The chips are named by reason_text() (pills in
    Grafana)."""
    cols = "namespace, workload, container, cve, package, sevr, np"
    s = f"""WITH wno AS (SELECT DISTINCT namespace, workload, wk, container, digest FROM CW WHERE __value__ >= 0),
wbe AS (SELECT DISTINCT namespace, workload, wk, container, digest FROM CWB WHERE __value__ >= 0),
lnw AS (SELECT DISTINCT {_key('CR')} AS k FROM CR WHERE __value__ >= 0),
lbe AS (SELECT DISTINCT {_key('CRB')} AS k FROM CRB WHERE __value__ >= 0),
ai AS ({_side("wno", "CV", True)}), bi AS ({_side("wbe", "CVB")}),
nk AS (SELECT ai.*, CASE WHEN lnw.k IS NULL THEN 0 ELSE 1 END AS ld FROM ai LEFT JOIN lnw ON lnw.k = ai.k),
bk AS (SELECT bi.*, CASE WHEN lbe.k IS NULL THEN 0 ELSE 1 END AS ld FROM bi LEFT JOIN lbe ON lbe.k = bi.k),
kn AS (SELECT DISTINCT cve FROM CK WHERE __value__ >= 0), kb AS (SELECT DISTINCT cve FROM CKB WHERE __value__ >= 0),
en AS (SELECT cve, MAX(__value__) AS epss FROM CE WHERE __value__ >= 0 GROUP BY cve),
eb AS (SELECT cve, MAX(__value__) AS epss FROM CEB WHERE __value__ >= 0 GROUP BY cve),
xn AS (SELECT namespace, workload, MAX({ACCESS_RANK}) AS a FROM CX WHERE __value__ >= 0 GROUP BY namespace, workload),
xb AS (SELECT DISTINCT namespace, workload, 0 AS a FROM CXB WHERE __value__ >= 0),
dn AS (SELECT {_key('CD')} AS k, __value__ AS du, (SELECT __value__ FROM CNW) AS t FROM CD WHERE __value__ >= 0),
nr AS (SELECT nk.*, CASE WHEN nk.ran = 1 THEN 9 WHEN sc.container IS NOT NULL THEN 2 ELSE 3 END AS why
  FROM nk LEFT JOIN bk ON {_keys("nk", "bk")}
  LEFT JOIN (SELECT DISTINCT namespace, wk, container FROM wbe) AS sc ON sc.namespace = nk.namespace
    AND sc.wk = nk.wk AND sc.container = nk.container
  WHERE bk.cve IS NULL AND nk.ld = 1),
at AS (SELECT nk.*, bk.ld AS lb, CASE WHEN nk.ld = 1 AND bk.ld = 0 THEN 1 WHEN nk.ld = 0 AND bk.ld = 1 THEN 2 ELSE 0
      END AS lc,
    CASE WHEN kn.cve IS NOT NULL AND kb.cve IS NULL THEN 1 WHEN kn.cve IS NULL AND kb.cve IS NOT NULL THEN 2 ELSE 0
      END AS kv,
    CASE WHEN COALESCE(en.epss, 0) >= {EPSS_MIN} AND COALESCE(eb.epss, 0) < {EPSS_MIN} THEN 1
      WHEN COALESCE(en.epss, 0) < {EPSS_MIN} AND COALESCE(eb.epss, 0) >= {EPSS_MIN} THEN 2 ELSE 0 END AS ep,
    CASE WHEN nk.sevr = 3 AND bk.sevr < 3 THEN 1 WHEN nk.sevr < 3 AND bk.sevr = 3 THEN 2 ELSE 0 END AS sv,
    CASE WHEN nk.fix = 1 AND bk.fix = 0 THEN 1 ELSE 0 END AS fa,
    CASE WHEN dn.du < dn.t AND dn.du >= dn.t - {since_seconds(since_sql)} THEN 1 ELSE 0 END AS od,
    CASE WHEN {_exploitable("nk", "kn", "en")} OR {_exploitable("bk", "kb", "eb")} THEN 1 ELSE 0 END AS ex
  FROM nk JOIN bk ON {_keys("nk", "bk")} LEFT JOIN kn ON kn.cve = nk.cve LEFT JOIN kb ON kb.cve = nk.cve
  LEFT JOIN en ON en.cve = nk.cve LEFT JOIN eb ON eb.cve = nk.cve LEFT JOIN dn ON dn.k = nk.k),
rr AS (SELECT bk.*, CASE WHEN wc.container IS NULL THEN 6 ELSE 4 END AS why
  FROM bk LEFT JOIN nk ON {_keys("bk", "nk")}
  LEFT JOIN (SELECT DISTINCT namespace, wk, container FROM wno) AS wc ON wc.namespace = bk.namespace
    AND wc.wk = bk.wk AND wc.container = bk.container
  WHERE nk.cve IS NULL AND bk.ld = 1),
xc AS (SELECT xn.namespace, xn.workload, xn.a, 1 AS nx FROM xn LEFT JOIN xb ON xb.namespace = xn.namespace
    AND xb.workload = xn.workload WHERE xb.workload IS NULL
  UNION ALL SELECT xb.namespace, xb.workload, xb.a, 0 FROM xb LEFT JOIN xn ON xn.namespace = xb.namespace
    AND xn.workload = xb.workload WHERE xn.workload IS NULL),
xl AS (SELECT nk.namespace, nk.workload, 1 AS nx, GROUP_CONCAT(DISTINCT CASE WHEN nk.sevr = 3 OR kn.cve IS NOT NULL
    THEN nk.cve END ORDER BY nk.cve SEPARATOR ' ') AS cves FROM nk LEFT JOIN kn ON kn.cve = nk.cve WHERE nk.ld = 1
    GROUP BY nk.namespace, nk.workload
  UNION ALL SELECT bk.namespace, bk.workload, 0, GROUP_CONCAT(DISTINCT CASE WHEN bk.sevr = 3 OR kb.cve IS NOT NULL
    THEN bk.cve END ORDER BY bk.cve SEPARATOR ' ') FROM bk LEFT JOIN kb ON kb.cve = bk.cve WHERE bk.ld = 1
    GROUP BY bk.namespace, bk.workload),
cha AS (
  SELECT {", ".join("nr." + c for c in cols.split(", "))}, 'new' AS kind, why, 0 AS kv, 0 AS ep, 0 AS sv,
    CASE WHEN nr.ld = 1 AND {_exploitable("nr", "kn", "en")} THEN 1 ELSE 0 END AS alert, 1 AS grp, 0 AS expl,
    0 AS fixav, version, fix, fv, '' AS note, nr.ld AS l1, 0 AS l0, 0 AS od
  FROM nr LEFT JOIN kn ON kn.cve = nr.cve LEFT JOIN en ON en.cve = nr.cve
  UNION ALL
  SELECT {cols}, CASE lc WHEN 1 THEN 'new' WHEN 2 THEN 'resolved' ELSE 'attr' END,
    CASE lc WHEN 1 THEN 1 WHEN 2 THEN 5 ELSE 0 END, kv, ep, sv,
    CASE WHEN (ld = 1 AND (kv + ep + sv + od > 0 OR (fa = 1 AND sevr = 3))) OR (lc > 0 AND ex = 1) THEN 1 ELSE 0 END,
    CASE WHEN kv = 1 OR ep = 1 OR sv = 1 OR od = 1 THEN 1 WHEN fa = 1 THEN 2 WHEN lc > 0 THEN 5 ELSE 4 END,
    CASE WHEN kv = 1 OR ep = 1 THEN 1 ELSE 0 END, fa, version, fix, fv, '', ld, lb, od
  FROM at WHERE kv + ep + sv + fa + lc + od > 0 AND (ld = 1 OR lb = 1)
  UNION ALL
  SELECT {", ".join("rr." + c for c in cols.split(", "))}, 'resolved', why, 0, 0, 0,
    CASE WHEN rr.ld = 1 AND {_exploitable("rr", "kb", "eb")} THEN 1 ELSE 0 END, 4, 0, 0, version, fix, fv, '', 0, rr.ld,
    0
  FROM rr LEFT JOIN kb ON kb.cve = rr.cve LEFT JOIN eb ON eb.cve = rr.cve
  UNION ALL
  SELECT xc.namespace, xc.workload, '', '', '', 0, 0, 'exposure', 8 - xc.nx, 0, 0, 0,
    CASE WHEN COALESCE(xl.cves, '') <> '' THEN 1 ELSE 0 END, 3, 0, 0, '', 0, '', COALESCE(xl.cves, ''), 0, 0, 0
  FROM xc JOIN xl ON xl.namespace = xc.namespace AND xl.workload = xc.workload AND xl.nx = xc.nx),
ch AS (SELECT * FROM cha WHERE (SELECT __value__ FROM CAB) > 0{" AND alert = 1" if alert_only else ""})"""
    # One line: the indentation alone costs a few hundred of the 10000 characters an SQL expression may have.
    return re.sub(r"\s+", " ", s), change_facts(since_sql.strip("'"))


# Reason chips by ch.why: new 2, 3, 9; load status 1 (now loaded), 5 (not loaded); resolved 4, 6; exposure 7, 8.
REASONS = [("now loaded", AMBER), ("new image", RED), ("new workload", NEUTRAL), ("fixed", FIX_C),
           ("no longer loaded", NEUTRAL), ("workload gone", NEUTRAL), ("now exposed", RED), ("no longer exposed", FIX_C),
           ("newly found", AMBER)]


def _flags():
    pct_ = round(EPSS_MIN * 100)
    return [("kv", ("on KEV", RED), ("off KEV", FIX_C)), ("ep", (f"EPSS ≥ {pct_}%", AMBER), (f"EPSS < {pct_}%", FIX_C)),
            ("sv", ("now critical", SEV["critical"]), ("no longer critical", FIX_C)),
            ("fixav", ("fix available", FIX_C), None), ("od", ("past SLA deadline", RED), None)]


def reason_text(t, changes=False):
    """SQL: the reasons of change row t as plain comma-separated text ("on KEV,fix available"). Grafana's pill cell
    draws each as a coloured pill (REASON_COLOURS), and the column filter works on plain text. changes: the Changes
    table, whose Change column already says now loaded or no longer loaded (those reasons are left out there)."""
    why = "CASE " + t + ".why " + " ".join(f"WHEN {n + 1} THEN ',{x}'" for n, (x, _) in enumerate(REASONS)
                                          if not (changes and n + 1 in (1, 5))) + " ELSE '' END"
    parts = [why] + [f"CASE {t}.{f} WHEN 1 THEN ',{up[0]}'" + (f" WHEN 2 THEN ',{down[0]}'" if down else "")
                     + " ELSE '' END" for f, up, down in _flags()]
    return f"SUBSTRING(CONCAT({', '.join(parts)}), 2)"


def reason_colours():
    out = dict(REASONS, **{"not loaded": NEUTRAL})
    for _, up, down in _flags():
        out.update([up] + ([down] if down else []))
    return out


def short_fix(pkg_sql, version_sql, fixed_sql, fix_sql):
    """A shorter fix_block for the Changes table (its SQL is near the 10000-character limit): the package and installed
    version in monospace, then the fixed version in green, or "no fix"."""
    return (f"CONCAT('<span style=\"font-family:monospace;font-size:12px\">', {pkg_sql}, ' ', {version_sql}, "
            f"CASE WHEN {fixed_sql} THEN CONCAT(' → <b style=\"color:{FIX_C}\">', {fix_sql}, '</b>') "
            f"ELSE ' · no fix' END, '</span>')")




def change_summary():
    w, refs = change_rows("'$since'", False)
    # Plain numbers: the table narrows with its column filters (Change, Reason), not with a hidden variable that
    # stays in the URL (2026-11-19: "alert-relevant only" under Show all).
    # New and resolved: CVEs that came or went with an image or a workload. Becoming loaded or no longer loaded in the
    # same image (why 1 and 5) counts apart, in grey: a restart makes the node-agent see a container load much more
    # at start (seen 2026-11-19: 54 "new" CVEs after new requests, without a new image).
    row = tiles((RED, "nw", "new", None), (FIX_C, "rs", "resolved", None), (NEUTRAL, "ld", "load status changed", None),
                (AMBER, "ex", "newly exploitable", None), (FIX_C, "fa", "fix available", None))
    s = f"""{w},
t AS (SELECT COALESCE(SUM(CASE WHEN kind = 'new' AND why <> 1 THEN 1 ELSE 0 END), 0) AS nw,
    COALESCE(SUM(CASE WHEN kind = 'resolved' AND why <> 5 THEN 1 ELSE 0 END), 0) AS rs,
    COALESCE(SUM(CASE WHEN why IN (1, 5) THEN 1 ELSE 0 END), 0) AS ld, COALESCE(SUM(expl), 0) AS ex,
    COALESCE(SUM(fixav), 0) AS fa FROM ch),
m AS (SELECT (SELECT __value__ FROM CAB) AS ab, (SELECT __value__ FROM CNW) AS et,
    (SELECT __value__ FROM CNW) - {since_seconds("'$since'")} AS bt, (SELECT __value__ FROM CLS) AS ls)
SELECT CASE WHEN m.ab > 0 THEN CONCAT('<div style="font-size:13px;color:{NEUTRAL}">Compared ',
    DATE_FORMAT(FROM_UNIXTIME(m.bt), '%d %b %H:%i'), ' → ', DATE_FORMAT(FROM_UNIXTIME(m.et), '%d %b %H:%i'),
    ' UTC (the end of the time range) · exporter list of ', DATE_FORMAT(FROM_UNIXTIME(m.ls), '%H:%i'), '</div>', {row})
  ELSE CONCAT('<div style="padding:12px;font-size:15px">No data from ', DATE_FORMAT(FROM_UNIXTIME(m.bt),
    '%d %b %H:%i'), ' UTC: nothing to compare with. Prometheus keeps 30 days at most; a new cluster has less.</div>')
  END AS Summary FROM t, m"""
    return table("Change summary", "Changes in the loaded CVEs between the comparison moment (Compare with) and the "
                 "end of the time range. New and resolved: CVEs that came or went with an image or a workload; load status "
                 "changed: now or no longer loaded in the same image, apart because a restart changes it. CVE rows "
                 "only; exposure changes are in the table. To see only one kind, "
                 "filter the table's Change column. The exporter list is the one the end of the range shows (it "
                 "lists every 5 minutes). Loaded CVEs only, whatever Show is set to.",
                 refs + [scalar("CLS", f"max(kubescape_cve_exporter_last_success_timestamp_seconds{{{C}}})"), sql(s)],
                 html("Summary"), "No data", header=False)


def changes_table():
    w, refs = change_rows("'$since'", False)
    # Grype lists one fixed version per release line ("1.24.6,1.25.1"): show the one in the installed line, else
    # the first. ponytail: FIX_CVE (smallest above the installed version) does not fit in the 10000 characters next
    # to change_rows(); this misses a list without the installed line whose first entry is below it.
    s = f"""{w}, cf AS (SELECT ch.*, CONCAT(',', SUBSTRING_INDEX({strip_v('ch.version')}, '.', 2), '.') AS lp,
  CONCAT(',', REPLACE(ch.fv, ' ', '')) AS fl FROM ch)
SELECT CASE WHEN ch.alert = 1 THEN 'alert' END AS Alert,
  CASE ch.why WHEN 1 THEN 'now loaded' WHEN 5 THEN 'no longer loaded' ELSE CASE ch.kind WHEN 'attr' THEN 'changed'
    ELSE ch.kind END END AS `Change`,
  CASE ch.sevr WHEN 3 THEN 'critical' WHEN 2 THEN 'high' WHEN 1 THEN 'medium' ELSE '' END AS Severity,
  CONCAT(ch.namespace, '/', ch.workload) AS Workload, ch.namespace AS ns, ch.workload AS wl,
  ch.container AS Container, ch.cve AS CVE,
  CONCAT(CASE WHEN ch.kind = 'exposure' THEN ch.note ELSE {short_fix("ch.package", "ch.version", "ch.fix = 1",
                        "CASE WHEN LOCATE(ch.lp, ch.fl) > 0 THEN SUBSTRING_INDEX(SUBSTRING(ch.fl, "
                        "LOCATE(ch.lp, ch.fl) + 1), ',', 1) ELSE SUBSTRING_INDEX(ch.fv, ',', 1) END")}
    END, CASE WHEN ch.np > 1 THEN CONCAT(' +', ch.np - 1, '&nbsp;more') ELSE '' END) AS Package,
  {reason_text("ch", True)} AS Reason,
  CASE xn.a WHEN 3 THEN 'public' WHEN 2 THEN 'restricted' END AS Exposure
FROM cf AS ch LEFT JOIN xn ON xn.namespace = ch.namespace AND xn.workload = ch.workload
ORDER BY ch.alert DESC, ch.grp, ch.sevr DESC, CASE WHEN ch.kind = 'exposure' THEN ch.why ELSE 0 END, ch.namespace, ch.workload, ch.container, ch.cve"""
    s = re.sub(r"\s+", " ", s)
    return table("Changes", "One row per loaded CVE that changed in a workload container, and per workload whose "
                 "exposure changed. new: new image (the CVE came with another image), new workload, newly found. "
                 "now loaded / no longer loaded: only the load status changed, in the same image (a restart makes a "
                 "pod load more at start); listed after the other changes. Changed: on KEV or off KEV, EPSS ≥ 10% or below, now critical or no longer "
                 "critical, fix available, past SLA deadline (its deadline passed since the comparison moment). "
                 "Exposure rows list the loaded "
                 "critical and KEV CVEs the change puts within (or out of) reach. Resolved: fixed (no longer "
                 "in the image), workload gone. A workload is matched without a trailing revision hash (Crossplane "
                 "providers); a container whose new image has no "
                 "relevancy data yet shows nothing until it has. alert: the change can start or stop "
                 "a vulnerability alert; those rows come first. Severity: now, or at the comparison moment for "
                 "resolved rows. Click a workload or CVE to open it on its tab. Loaded CVEs only, whatever Show is "
                 "set to: what changed in CVEs that nothing loads is on the CVEs tab (Show all, new).",
                 refs + [sql(s)],
                 html("Package") + hide("ns", "wl") + [sev_pill("Severity"), pill_col("Reason", reason_colours())]
                 # Plain values drawn as pills by Grafana (an HTML chip costs SQL characters).
                 + [pill_col("Alert", {"alert": RED}),
                    pill_col("Change", {"new": RED, "changed": AMBER, "now loaded": NEUTRAL,
                                        "no longer loaded": NEUTRAL, "resolved": FIX_C, "exposure": EXPOSURE_C}), pill_col("Exposure", {"public": EXPOSURE_C,
                                                                             "restricted": EXPOSURE_C})]
                 + [dlink("Workload", "Workloads", namespace=fld("ns"), workload=fld("wl")),
                    dlink("CVE", "CVEs", cve=fld("CVE"))]
                 + [width("Alert", 70), width("Change", 140), width("Workload", 220), width("CVE", 190), width("Exposure", 105)]
                 # Exposure rows have no container or CVE: blank, not the table's "Nothing changed".
                 + [by(c, {"id": "noValue", "value": " "}) for c in ("Severity", "Container", "CVE", "Alert",
                                                                       "Exposure")],
                 # $change may narrow the table (the verdict's links set it): the summary above says so.
                 "Nothing changed, or nothing matches the filter shown above")


def changes():
    return [(text("**Changes**: what changed since the moment picked in **Compare with**, up to the end of the time "
                  "range: CVEs that became loaded, exploitable or fixable, CVEs that went away, and workloads that "
                  "became reachable from outside. Becoming loaded or no longer loaded in the same image only changes the **load status** "
                  "(now loaded, no longer loaded): counted apart from new and resolved and listed last, because a "
                  "restarted pod loads more at start. Loaded CVEs only, "
                  "whatever **Show** is set to. Rows marked "
                  "**alert** can start or stop a vulnerability alert."), 0, 0, 24, 3),
            (change_summary(), 0, 3, 24, 5), (changes_table(), 0, 8, 24, 20)]


# --- SLA: the deadline of each finding (README.md, Vulnerabilities, "SLA") -------------------------------------------

SLA_SOON = 7  # days: "due soon" leaves a week to plan the update
SLA_STATUS = {"overdue": RED, "due soon": AMBER, "on track": FIX_C}
# The findings with a deadline, following every filter (f has the severity and the image): lft is the time left.
SLA_ROWS = """d AS (SELECT due.*, f.sevr, due.due_at - UNIX_TIMESTAMP() AS lft FROM due
  JOIN f ON f.namespace = due.namespace AND f.workload = due.workload AND f.container = due.container
  AND f.cve = due.cve)"""


def sla_summary():
    w, refs = with_views("f", "due")
    row = tiles((RED, "t.od", "overdue", None), (AMBER, "t.sn", f"due within {SLA_SOON} days", None),
                (FIX_C, "t.ok", "on track", None))
    s = f"""{w}, {SLA_ROWS}
SELECT CASE WHEN t.n = 0 THEN '<div style="padding:12px;font-size:15px">No finding in this selection has an SLA
  deadline. Deadlines need SLA terms on the exporter (the chart value sla).</div>' ELSE CONCAT({row}) END AS Summary
FROM (SELECT COUNT(*) AS n, COALESCE(SUM(CASE WHEN lft < 0 THEN 1 ELSE 0 END), 0) AS od,
  COALESCE(SUM(CASE WHEN lft >= 0 AND lft < {SLA_SOON * 86400} THEN 1 ELSE 0 END), 0) AS sn,
  COALESCE(SUM(CASE WHEN lft >= {SLA_SOON * 86400} THEN 1 ELSE 0 END), 0) AS ok FROM d) AS t"""
    return table("SLA summary", "Loaded CVEs of running workload containers by their SLA deadline: past it (the "
                 "VulnerabilityRelevantOverdue alert), due within a week, or later. One per container and CVE, "
                 "following the filters at the top.", refs + [sql(re.sub(r"\s+", " ", s))], html("Summary"),
                 "No data", header=False)


def sla_table():
    w, refs = with_views("f", "due", "dst", "pub", "fxs")
    over = chip_sql(f"CONCAT({span('-d.lft')}, ' over')", RED)
    soon = chip_sql(f"CONCAT({span('d.lft')}, ' left')", AMBER)
    s = f"""{w}, {SLA_ROWS}
SELECT CASE WHEN d.lft < 0 THEN 'overdue' WHEN d.lft < {SLA_SOON * 86400} THEN 'due soon' ELSE 'on track' END AS Status,
  CASE WHEN d.lft < 0 THEN {over} WHEN d.lft < {SLA_SOON * 86400} THEN {soon}
    ELSE CONCAT({span('d.lft')}, ' left') END AS `Time`,
  d.due_at * 1000 AS deadline, dst.start_at * 1000 AS start, d.sla AS Term,
  CASE d.sevr WHEN 3 THEN 'critical' WHEN 2 THEN 'high' WHEN 1 THEN 'medium' ELSE '' END AS Severity,
  CONCAT(d.namespace, '/', d.workload) AS Workload, d.namespace AS ns, d.workload AS wl, d.container AS Container,
  d.cve AS CVE, pub.published * 1000 AS published, fxs.seen * 1000 AS fixseen
FROM d LEFT JOIN dst ON dst.namespace = d.namespace AND dst.workload = d.workload AND dst.container = d.container
  AND dst.cve = d.cve LEFT JOIN pub ON pub.cve = d.cve LEFT JOIN fxs ON fxs.cve = d.cve
ORDER BY d.due_at, d.sevr DESC, d.namespace, d.workload, d.container, d.cve"""

    def date(col, name):
        # A number, so the column sorts by date; the day first, as people here write it.
        return by(col, {"id": "displayName", "value": name}, {"id": "unit", "value": DATE},
                  {"id": "custom.width", "value": 125}, {"id": "noValue", "value": "–"})
    return table("SLA deadlines", "One row per loaded CVE of a running workload container with an SLA deadline, the "
                 "most overdue first. Status: overdue (red, past its deadline: the VulnerabilityRelevantOverdue "
                 f"alert), due soon (orange, within {SLA_SOON} days) or on track (green). Term: the SLA term that set "
                 "the deadline (exploited, critical, high or other); the earliest one that applies counts. "
                 "Deadline: the day in Counted from plus the term. Counted from: the moment the term started, by "
                 "the exporter's --sla-from: the day it first saw a fix (the default; a CVE without a fix has no "
                 "deadline and is not listed), the day it first saw the finding on the cluster, or the day the CVE "
                 "was published. The exploited term counts from the day a catalog listed the CVE when that is later. "
                 "Published: the day the CVE was published. Fix seen: the day the exporter first saw a fix "
                 "for it, which is not the day the fix was released (only with the exporter's cache volume). "
                 "Click a workload or CVE to open it on its tab.", refs + [sql(re.sub(r"\s+", " ", s))],
                 html("Time") + hide("ns", "wl") + [pill_col("Status", SLA_STATUS), sev_pill("Severity")]
                 + [date("deadline", "Deadline"), date("start", "Counted from"), date("published", "Published"),
                    date("fixseen", "Fix seen")]
                 + [dlink("Workload", "Workloads", namespace=fld("ns"), workload=fld("wl")),
                    dlink("CVE", "CVEs", cve=fld("CVE"))]
                 + [width("Status", 110), width("Time", 120), width("Term", 100), width("Severity", 100),
                    width("CVE", 190)], "No finding in this selection has an SLA deadline")


def sla():
    return [(text("**SLA**: the deadline of each loaded CVE of a running workload, from the SLA terms set on the "
                  "exporter and the moment it counts them from (by default the first fix it saw, so a CVE without a "
                  "fix has no deadline). **Overdue** findings are past their deadline and fire the overdue alert; "
                  f"**due soon** ones have less than {SLA_SOON} days left."), 0, 0, 24, 2),
            (sla_summary(), 0, 2, 24, 4), (sla_table(), 0, 6, 24, 20)]


TABS = [("Overview", today), ("Changes", changes), ("Workloads", workloads), ("CVEs", cves), ("Images", images),
        ("Upgrades", upgrades), ("Exposure", exposure), ("SLA", sla), ("Trends and data", trends)]

# --- v2 dashboard ------------------------------------------------------------------------------------------------------


ALL = {"text": ["All"], "value": ["$__all"]}
# Narrows every CVE panel. The verdict and the to-do list follow the alerts and ignore
# it. The relevant series carry no severity; they are narrowed through the join with the image series.
SEVERITY = {"kind": "CustomVariable", "spec": {
    "name": "severity", "label": "Severity", "query": "critical,high,medium",
    "current": {"text": ["All"], "value": ["$__all"]},
    "options": [{"selected": False, "text": v, "value": v} for v in ("critical", "high", "medium")],
    "multi": True, "includeAll": True, "allValue": ".*", "hide": "dontHide", "skipUrlSync": False,
    "allowCustomValue": False}}
SHOW = {"kind": "CustomVariable", "spec": {
    "name": "show", "label": "Show", "query": "loaded : relevant,all", "current": {"text": "loaded", "value": "relevant"},
    # The option text says "loaded" like every panel; the value stays "relevant" so existing URLs keep working.
    "options": [{"selected": True, "text": "loaded", "value": "relevant"},
                {"selected": False, "text": "all", "value": "all"}],
    "multi": False, "includeAll": False, "hide": "dontHide", "skipUrlSync": False, "allowCustomValue": False,
    "description": "loaded: CVEs whose package is loaded at runtime. all: every CVE in the image."}}

# The Changes tab's comparison moment. 28 days, not 30: the window at B stays inside 30 days of retention.
SINCE = {"kind": "CustomVariable", "spec": {
    "name": "since", "label": "Compare with", "query": "yesterday : 1d,last week : 7d,4 weeks ago : 28d",
    "current": {"text": "yesterday", "value": "1d"},
    "options": [{"selected": v == "1d", "text": t, "value": v}
                for t, v in (("yesterday", "1d"), ("last week", "7d"), ("4 weeks ago", "28d"))],
    "multi": False, "includeAll": False, "hide": "dontHide", "skipUrlSync": False, "allowCustomValue": False,
    "description": "The Changes tab compares the end of the time range with this moment before it."}}



# The SLA tab only shows on a cluster whose exporter has SLA terms: without them it would be an empty tab for most
# users. Grafana shows or hides a tab by a variable's value, so this hidden variable is the cluster's name when the
# exporter serves deadlines and empty otherwise. Not in the URL: it is no filter, and a link must not carry it to
# another cluster.
HAS_SLA = var("has_sla", "SLA", f"kubescape_workload_finding_due_timestamp_seconds{{{C}}}", "cluster",
              {"text": "", "value": ""}, False)
HAS_SLA["spec"].update({"hide": "hideVariable", "skipUrlSync": True, "allowCustomValue": False})
ONLY_WITH = {"SLA": {"kind": "ConditionalRenderingGroup", "spec": {"visibility": "show", "condition": "and", "items": [
    {"kind": "ConditionalRenderingVariable", "spec": {"variable": "has_sla", "operator": "matches", "value": ".+"}}]}}}


def build():
    layout = {"kind": "TabsLayout", "spec": {"tabs": [
        {"kind": "TabsLayoutTab", "spec": {"title": t, "layout": grid(f()), **(
            {"conditionalRendering": ONLY_WITH[t]} if t in ONLY_WITH else {})}} for t, f in TABS]}}
    return {
        "apiVersion": "dashboard.grafana.app/v2",
        "kind": "Dashboard",
        "metadata": {"name": "kubescape-vulnerabilities"},
        "spec": {
            "title": "Vulnerabilities",
            "description": "Are we vulnerable now, and what do we fix today? CVEs in the images running on the "
                           "cluster from the Kubescape operator through kubescape-findings-exporter, with runtime "
                           "relevancy, EPSS, known exploited CVEs (CISA KEV, ENISA EUVD) and exposure. The verdict "
                           "follows the vulnerability alerts.",
            "tags": ["security", "kubescape"],
            "editable": True,
            "cursorSync": "Crosshair",
            "liveNow": False,
            "preload": False,
            # The other Kubescape dashboard, for the same cluster and namespaces (both have these two variables). It
            # does not take the time range along: Posture draws its scores over its own range, and from now to now
            # there is nothing to draw.
            "links": [{"title": "Posture", "type": "link", "icon": "dashboard",
                       "tooltip": "Kubescape configuration scans (posture and compliance), for this cluster",
                       "url": "/d/kubescape-posture/posture?var-cluster=${cluster}&${namespace:queryparam}",
                       "tags": [], "asDropdown": False, "targetBlank": False, "includeVars": False,
                       "keepTime": False}],
            "annotations": [],
            # From now to now: every tab shows the state at the end of the range and no panel reads the range, so a
            # default of "Last 7 days" suggested the numbers were about a week.
            "timeSettings": {"timezone": "browser", "from": "now", "to": "now", "autoRefresh": "",
                             "autoRefreshIntervals": ["5m", "15m", "30m", "1h", "2h", "1d"], "hideTimepicker": False,
                             "fiscalYearStartMonth": 0},
            "variables": [
                var("cluster", "Cluster", "kubescape_image_info", "cluster",
                    {"text": "", "value": ""}, False),
                var("namespace", "Namespace", f"kube_pod_container_info{{{C}}}", "namespace", ALL, True),
                var("workload", "Workload", f"namespace_workload_pod:kube_pod_owner:relabel{{{C}, {NS}}}",
                    "workload", ALL, True),
                var("image", "Image", f"kubescape_image_info{{{C}}}", "image", ALL, True),
                var("cve", "CVE", f'kubescape_image_vulnerability{{{C}, image=~"$image"}}', "cve", ALL,
                    True),
                SEVERITY,
                SHOW,
                SINCE,
                HAS_SLA,
            ],
            "elements": elements,
            "layout": layout,
        },
    }


if __name__ == "__main__":
    with open(sys.argv[1], "w") as f:
        json.dump(build(), f, indent=2)
        f.write("\n")
