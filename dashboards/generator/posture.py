"""Generates kubescape-posture.json ("Posture", Grafana v2 dashboard).
Usage: python3 dashboards/generator/posture.py <out.json> (or dashboards/generator/generate.sh).

Modelled on Kubescape's Headlamp plugin (kubescape/headlamp-plugin, src/compliance): a score per framework, and per
framework the views Controls, Resources and Namespaces. Scores as in the plugin: per control passed / all resources it
was evaluated on (passed, failed, skipped), a control without resources counts as 100%, a framework is the average of
its controls (recording rules of the chart); a namespace's compliance is its passed checks / all its checks.

Tables join their Prometheus queries with Grafana SQL expressions (as requests-vs-usage.json does) and render
severity and Pod Security Standard labels as HTML chips (markdown cells).
"""
import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import (  # noqa: E402
    AMBER, by, chip, count_col, elements, fill, GREEN, grid, hide, html as lib_html, NEUTRAL, RED, SEV, sql, sql_str,
    target, text, thresholds, var, width, with_columns)

C = 'cluster="$cluster"'
NS = 'namespace=~"$namespace"'
NS_ONLY = 'namespace=~"$namespace", namespace!=""'
CLUSTER_WIDE = 'namespace=""'
ENFORCE = "label_pod_security_kubernetes_io_enforce"
WARN = "label_pod_security_kubernetes_io_warn"
TABS = [("CIS", "cis-v1.12.0"), ("NSA", "NSA"), ("Security", "security")]
# Severity colours as on the Vulnerabilities dashboard (critical purple, high red, medium orange); low is grey there
# being no low CVEs. Status colours (red, amber, green, grey) mean the same on both dashboards.
SEV_COLOR = SEV
RED_C, AMBER_C, GREEN_C, NEUTRAL_C = RED, AMBER, GREEN, NEUTRAL
PSS_COLOR = {"privileged": "#E02F44", "baseline": "#FF9830", "restricted": "#56A64B"}
# The controls that the `restricted` Pod Security Standard adds on top of `baseline`, as per-workload Kubescape
# controls (regolibrary v2.0.39): C-0013 non-root, C-0016 privilege escalation, C-0210 seccomp RuntimeDefault, C-0055
# Linux hardening (no seccomp, AppArmor, SELinux or capabilities set at all), C-0046 added capabilities. Left out:
# C-0197/C-0198/C-0200/C-0201 check the namespace's PSA labels, C-0217..C-0220 PodSecurityPolicies, C-0211 bundles
# many unrelated settings.
RESTRICTED = ["C-0013", "C-0016", "C-0046", "C-0055", "C-0210"]


# --- PromQL -----------------------------------------------------------------------------------------------------------
# max by: after an exporter restart the old and the new pod serve the same series for a few minutes (they differ only
# in pod and instance); reduce each series to its own labels first.


def fw_controls(fw):
    return f'max by (cluster, control) (kubescape_posture_framework_control{{{C}, framework="{fw}"}})'


def checks(fw, sel, by):
    """Resources per status for the framework's controls (a check is one resource evaluated against one control)."""
    return (f"sum by ({by}) (max by (cluster, namespace, control, status) (kubescape_posture_control_resources{{{C}, "
            f"{sel}}}) and on (cluster, control) {fw_controls(fw)})")


def failed(fw, sel):
    return (f"max by (cluster, namespace, kind, name, binding, control) (kubescape_posture_resource_failed{{{C}, "
            f"{sel}}}) and on (cluster, control) {fw_controls(fw)}")


INFO = f"max by (control, name, severity) (kubescape_posture_control_info{{{C}}})"
PSS = with_columns(fill(fill(f"max by (namespace, {ENFORCE}, {WARN}) (kube_namespace_labels{{{C}}})", ENFORCE), WARN),
                   "namespace", ENFORCE, WARN)
FAILED_LABELS = ("namespace", "kind", "name", "binding", "control")


def failed_rows(fw, sel):
    return with_columns(fill(fill(failed(fw, sel), "binding"), "namespace"), *FAILED_LABELS)


# --- SQL (Grafana SQL expressions, MySQL dialect) ---------------------------------------------------------------------

# Text colour on a filled chip: white on every colour now that medium is orange, not yellow.
def sev_chip(col, active="1"):
    """Severity chip; filled when `active` (an SQL condition) holds, outlined otherwise: like Headlamp, a control that
    fails stands out."""
    whens = " ".join(f"WHEN {sql_str(s)} THEN CASE WHEN {active} THEN {sql_str(chip(s.capitalize(), c))} "
                     f"ELSE {sql_str(chip(s.capitalize(), c, False))} END" for s, c in SEV_COLOR.items())
    return f"CASE {col} {whens} ELSE {sql_str(chip('Unknown', '#8E8E8E', False))} END"


def score_bar(x):
    """SQL: a 0-1 score as the Vulnerabilities dashboard draws its bars: a solid rounded bar (red below 60%, amber
    below 80%, green) on a faint track, the percentage next to it. Grafana's gauge cell drew tinted blocks instead."""
    color = f"CASE WHEN {x} < 0.6 THEN '{RED_C}' WHEN {x} < 0.8 THEN '{AMBER_C}' ELSE '{GREEN_C}' END"
    return (f"CASE WHEN {x} IS NULL THEN '' ELSE CONCAT('<div style=\"display:flex;gap:8px;align-items:center\">"
            f"<div style=\"width:75%;height:10px;border-radius:3px;background:{NEUTRAL_C}33\"><div style=\"height:10px;"
            "border-radius:3px;background:', "
            f"{color}, ';width:', FLOOR({x} * 100), '%\"></div></div><span style=\"width:40px;text-align:right\">', "
            f"CAST(FLOOR({x} * 100 + 0.5) AS SIGNED), '%</span></div>') END")


def sev_rank(col):
    return f"CASE {col} WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END"


def sev_color(rank):
    whens = " ".join(f"WHEN {r} THEN {sql_str(c)}" for r, c in zip((4, 3, 2, 1), SEV_COLOR.values()))
    return f"CASE {rank} {whens} ELSE '#8E8E8E' END"


def pss_chip(col):
    whens = " ".join(f"WHEN {sql_str(p)} THEN {sql_str(chip(p, c))}" for p, c in PSS_COLOR.items())
    return f"CASE COALESCE({col}, '') {whens} ELSE COALESCE({col}, '') END"


# --- panels (classic panel shape, converted to v2 elements by element()) -----------------------------------------------

def hidden(ref, expr):
    return {"refId": ref, "expr": expr, "format": "table", "instant": True, "range": False, "hide": True}


SCORE = [(RED_C, None), (AMBER_C, 0.6), (GREEN_C, 0.8)]
# Counts: grey at zero, coloured above it (as the Vulnerabilities tiles), so an empty selection does not alarm.
RED = [(NEUTRAL_C, None), (RED_C, 1)]


# color_mode "value": the number in its colour on the plain panel, like the Vulnerabilities tiles (no filled cards).
def stat(title, desc, targets, unit="none", decimals=0, steps=RED, text_mode="value", color_mode="value"):
    return {"type": "stat", "title": title, "description": desc, "targets": targets,
            "fieldConfig": {"defaults": {"unit": unit, "decimals": decimals, "color": {"mode": "thresholds"},
                                         "thresholds": thresholds(*steps)}, "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "colorMode": color_mode, "graphMode": "none", "justifyMode": "center",
                        "orientation": "auto", "textMode": text_mode, "wideLayout": True}}


def score_stat(title, desc, targets, text_mode="value"):
    return stat(title, desc, targets, "percentunit", 0, SCORE, text_mode)


def trend(title, targets):
    return {"type": "timeseries", "title": title, "description": "From the posture recording rules.",
            "targets": targets,
            "fieldConfig": {"defaults": {"unit": "percentunit", "decimals": 0, "min": 0, "max": 1,
                                         "custom": {"lineWidth": 2, "fillOpacity": 8, "showPoints": "auto",
                                                    "gradientMode": "opacity"}}, "overrides": []},
            "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}}}


def html(*names):
    """HTML columns that do not grow with their content. ponytail: lib.html grows (DESIGN.md); switch to it when
    this dashboard is restyled, and check that no row height changes for the worse."""
    return lib_html(*names, grow=False)


def WRAP(name):
    return by(name, {"id": "custom.cellOptions", "value": {"type": "auto", "wrapText": True}})


CONTROL_LINK = by("ID", {"id": "links", "value": [{"title": "What ${__data.fields.ID} checks and how to fix it",
                                                   "url": "https://hub.armosec.io/docs/${__data.fields.ID}",
                                                   "targetBlank": True}]}, {"id": "custom.width", "value": 80})
# Keeps the tab and the other variables; a link to the bare dashboard URL would land on the first tab.
NAMESPACE_LINK = by("Namespace", {"id": "links", "value": [{
    "title": "Show only ${__data.fields.Namespace}",
    "url": "/d/kubescape-posture/posture${__url.params:exclude:var-namespace}"
           "&var-namespace=${__data.fields.Namespace}"}]})


def table(title, desc, targets, overrides, no_value="Nothing to show"):
    return {"type": "table", "title": title, "description": desc, "targets": targets,
            "fieldConfig": {"defaults": {"unit": "none", "decimals": 0, "noValue": no_value,
                                         "custom": {"align": "auto", "filterable": True}},
                            "overrides": overrides},
            "options": {"showHeader": True, "cellHeight": "md", "sortBy": []}}


# --- shared tables ----------------------------------------------------------------------------------------------------

def resources_table(fw, title, sel, desc, with_namespace):
    """One row per failing resource with its failed controls as severity-coloured IDs, worst first."""
    targets = [hidden("A", failed_rows(fw, sel)), hidden("B", INFO)]
    ns_cols, join_p, group = "", "", ""
    if with_namespace:
        targets.append(hidden("P", PSS))
        ns_cols = f"f.namespace AS Namespace, {pss_chip('MAX(P.' + ENFORCE + ')')} AS `PSS enforce`, "
        join_p = "LEFT JOIN P ON P.namespace = f.namespace"
        group = "f.namespace, "
    worst = "CASE MAX(f.r) WHEN 4 THEN 'critical' WHEN 3 THEN 'high' WHEN 2 THEN 'medium' WHEN 1 THEN 'low' END"
    expr = f"""SELECT {ns_cols}f.kind AS Kind, f.name AS Resource, CASE f.binding WHEN '-' THEN '' ELSE f.binding END
    AS Binding,
  {sev_chip(worst)} AS Worst, COUNT(*) AS `Failed controls`,
  GROUP_CONCAT(f.control ORDER BY f.r DESC, f.control SEPARATOR ', ') AS Controls, MAX(f.r) AS _rank
FROM (
  SELECT A.namespace, A.kind, A.name, A.binding, A.control, {sev_rank("B.severity")} AS r
  FROM A JOIN B ON B.control = A.control WHERE A.__value__ > 0
) f {join_p}
GROUP BY {group}f.kind, f.name, f.binding
ORDER BY _rank DESC, COUNT(*) DESC, {group}f.kind, f.name"""
    # GROUP_CONCAT stops at 1024 characters (MySQL default), so the list is plain IDs, not HTML.
    overrides = [*html("Worst"), *hide("_rank"), width("Worst", 100), width("Kind", 150), WRAP("Controls"),
                 count_col("Failed controls", RED_C, 130), by("Binding", {"id": "noValue", "value": " "})]
    if with_namespace:
        overrides += [*html("PSS enforce"), NAMESPACE_LINK, width("PSS enforce", 120), width("Namespace", 190)]
    return table(title, desc, targets + [sql(expr)], overrides, "Nothing fails")


def controls_table(fw, title):
    rank = sev_rank("B.severity")
    expr = f"""SELECT {sev_chip("B.severity", "r.failed > 0")} AS Severity, B.control AS ID, B.name AS Control,
  {score_bar("r.passed / r.total")} AS Compliance, r.failed AS Failed, r.passed AS Passed, r.skipped AS Skipped,
  {rank} AS _rank
FROM B JOIN (
  SELECT control, SUM(CASE WHEN status = 'passed' THEN __value__ ELSE 0 END) AS passed,
    SUM(CASE WHEN status = 'failed' THEN __value__ ELSE 0 END) AS failed,
    SUM(CASE WHEN status = 'skipped' THEN __value__ ELSE 0 END) AS skipped, SUM(__value__) AS total
  FROM A WHERE __value__ > 0 GROUP BY control
) r ON r.control = B.control
ORDER BY CASE WHEN r.failed > 0 THEN 1 ELSE 0 END DESC, _rank DESC, r.failed DESC, B.control"""
    return table(
        "Controls", f"Every {title} control evaluated on resources in the selected namespaces, failing ones first, "
        "then by severity. Compliance: passed / all resources the control was evaluated on (skipped ones count as "
        "not passed). Controls of the framework without any resource here count as 100% in the score and are not "
        "listed. Click an ID for what the control checks and how to fix it.",
        [hidden("A", with_columns(checks(fw, NS, "control, status"), "control", "status")),
         hidden("B", f"{INFO} and on (control) max by (control) ({fw_controls(fw)})"), sql(expr)],
        [*html("Severity", "Compliance"), *hide("_rank"), width("Severity", 100), CONTROL_LINK, width("Compliance", 200),
         count_col("Failed", RED_C), count_col("Passed", GREEN_C), width("Skipped", 90)])


def namespaces_table(columns, desc, title="Namespaces"):
    """columns: [(column title, framework)]. Compliance per namespace = passed checks / all checks."""
    targets, cols, joins = [hidden("P", PSS)], [], []
    refs = "ABCDEFGH"
    for i, (col, fw) in enumerate(columns):
        ref = refs[i]
        targets.append(hidden(ref, with_columns(checks(fw, NS_ONLY, "namespace, status"), "namespace", "status")))
        cols.append(f"{score_bar(ref + 'r.compliance')} AS `{col}`")
        joins.append(f"""LEFT JOIN (SELECT namespace, SUM(CASE WHEN status = 'passed' THEN __value__ ELSE 0 END)
    / SUM(__value__) AS compliance, SUM(__value__) AS checks,
    SUM(CASE WHEN status = 'failed' THEN __value__ ELSE 0 END) AS failed FROM {ref} WHERE __value__ > 0
    GROUP BY namespace) {ref}r
  ON {ref}r.namespace = n.namespace""")
    names = "SELECT DISTINCT namespace FROM (" + " UNION ALL ".join(
        f"SELECT namespace FROM {refs[i]} WHERE __value__ > 0" for i in range(len(columns))) + ") u"
    single = len(columns) == 1
    extra = ", Ar.checks AS Checks, Ar.failed AS Issues" if single else ""
    expr = f"""SELECT n.namespace AS Namespace, {pss_chip('P.' + ENFORCE)} AS `PSS enforce`,
  {pss_chip('P.' + WARN)} AS `PSS warn`, {', '.join(cols)}{extra}
FROM ({names}) n
LEFT JOIN P ON P.namespace = n.namespace
{chr(10).join(joins)}
ORDER BY {'Ar.compliance, ' if single else ''}n.namespace"""
    overrides = [*html("PSS enforce", "PSS warn"), NAMESPACE_LINK, width("PSS enforce", 120),
                 width("PSS warn", 120), *html(*(c for c, _ in columns)), *(width(c, 200) for c, _ in columns)]
    if single:
        overrides += [width("Checks", 90), count_col("Issues", RED_C)]
    return table(title, desc, targets + [sql(expr)], overrides)


# --- tabs -------------------------------------------------------------------------------------------------------------

def framework_tab(title, fw):
    fw_score = f'kubescape:posture_framework_score:avg{{{C}, framework="{fw}"}}'
    section_score = f'kubescape:posture_section_score:avg{{{C}, framework="{fw}"}}'
    failed_sel = NS + ', status="failed"'
    overview = [
        (text(f"**{title}** is a list of Kubescape controls. A **check** is one resource against one control; a "
              "failed check is a **configuration issue**. Below: **Controls** (score per control), **Resources** "
              "(what fails where) and **Namespaces**. Click a namespace to narrow everything to it."), 0, 0, 24, 2),
        (score_stat(f"{title} compliance", f"{title} score as Kubescape computes it: per control passed / all resources "
                    "it was evaluated on, averaged over every control of the framework (a control without resources "
                    "on the cluster counts as 100%). The whole cluster; not narrowed by the namespace selection.",
                    [target("A", fw_score)]), 0, 2, 6, 5),
        (stat("Checks", f"Resources x {title} controls evaluated in the selected namespaces.",
              [target("A", f"sum({checks(fw, NS, 'cluster')}) or vector(0)")], steps=[("text", None)]),
         6, 2, 6, 5),
        (stat("Configuration issues", "Failed checks in the selected namespaces.",
              [target("A", f"sum({checks(fw, failed_sel, 'cluster')}) or vector(0)")]), 12, 2, 6, 5),
        (stat("Failed controls", f"{title} controls with at least one failing resource in the selected namespaces.",
              [target("A", f"count(count by (control) ({failed(fw, NS)})) or vector(0)")],
              steps=[(NEUTRAL_C, None), (AMBER_C, 1)]), 18, 2, 6, 5),
    ]
    trends = [target("A", fw_score, "{{framework}}", instant=False)]
    if fw.startswith("cis-"):
        overview.append((score_stat(
            "CIS sections", "Score per section of the CIS benchmark, computed like the framework score. "
            "On a managed Kubernetes service the provider runs the "
            "control plane, so sections 1-3 have no resources on the cluster and count as 100%, "
            "as in Kubescape. 4 Worker Nodes is the score of the nodes (kubelet and node configuration).",
            # One query per section: a stat panel keeps the order of its queries, not of the series.
            [target(chr(ord("A") + i), f'kubescape:posture_section_score:avg{{{C}, framework="{fw}", section="{n}"}}',
                    "{{section}}. {{section_name}}") for i, n in enumerate("12345")], "value_and_name"), 0, 7, 24, 4))
        overview[-1][0]["fieldConfig"]["defaults"]["noValue"] = (
            "No section data: needs kubescape-findings-exporter with the sections feed")
        trends.append(target("B", section_score, "{{section}}. {{section_name}}", instant=False))
    namespaced_desc = (f"Every resource in the selected namespaces that fails a {title} control, worst first. "
                       "Controls: the IDs of the controls it fails, most severe first. PSS enforce: the "
                       "Pod Security Standard of its namespace; a finding in a privileged namespace is usually "
                       "deliberate, one in a baseline namespace something to fix or record as an exception. "
                       "Binding: the role binding that gives an RBAC subject its rights.")
    cluster_desc = (f"Cluster-scoped resources that fail a {title} control: nodes (kubelet and node configuration; "
                    "on a managed Kubernetes service the provider manages the node image, so not every check can be "
                    "fixed here), cluster roles and cluster role "
                    "bindings. They have no namespace or Pod Security Standard and are not affected by the namespace "
                    "selection.")
    cw_compliance = (f"sum({checks(fw, CLUSTER_WIDE + ', status=' + chr(34) + 'passed' + chr(34), 'cluster')}) / "
                     f"sum({checks(fw, CLUSTER_WIDE, 'cluster')})")
    return rows([
        ("Overview", overview, False, True),
        ("Controls", [(controls_table(fw, title), 0, 0, 24, 14)], False, False),
        ("Resources", [(resources_table(fw, "Resources", NS_ONLY, namespaced_desc, True), 0, 0, 24, 14)], False,
         False),
        ("Namespaces", [(namespaces_table([("Compliance", fw)], f"{title} compliance per namespace: passed checks / "
                                          "all checks (as Headlamp), with the Pod Security Standard the namespace "
                                          "enforces and warns about. Issues: failed checks. Click a namespace to show "
                                          "only that namespace."), 0, 0, 24, 10)], False, False),
        ("Cluster-wide", [
            (score_stat("Cluster-wide compliance", "Passed checks / all checks of the cluster-scoped resources.",
                        [target("A", cw_compliance)]), 0, 0, 4, 10),
            (resources_table(fw, "Cluster-scoped resources", CLUSTER_WIDE, cluster_desc, False), 4, 0, 20, 10)],
         False, False),
        ("Score over time", [(trend("Score over time", trends), 0, 0, 24, 8)], True, False),
    ])


ALL_SCORE = f'kubescape:posture_framework_score:avg{{{C}, framework=~"{"|".join(fw for _, fw in TABS)}"}}'


def restricted_table():
    expr = """SELECT f.namespace AS Namespace, f.kind AS Kind, f.name AS Resource,
  COUNT(*) AS `Failed controls`, GROUP_CONCAT(f.control ORDER BY f.control SEPARATOR ', ') AS Controls
FROM (
  SELECT A.namespace, A.kind, A.name, A.control
  FROM A JOIN B ON B.control = A.control WHERE A.__value__ > 0
) f
GROUP BY f.namespace, f.kind, f.name
ORDER BY f.namespace, COUNT(*) DESC, f.kind, f.name"""
    return table(
        "Path to restricted", "Resources in namespaces that enforce the baseline Pod Security Standard and still fail "
        "a control that restricted requires (" + ", ".join(RESTRICTED) + ": non-root, no privilege escalation, "
        "capabilities, hardening, seccomp). PSS only warns about these in baseline namespaces: this is the list to "
        "work through before a namespace can enforce restricted. Failed controls: how many of those it fails. "
        "Independent of the frameworks.",
        [hidden("A", with_columns(
            f"max by (cluster, namespace, kind, name, control) (kubescape_posture_resource_failed{{{C}, {NS}, "
            f'control=~"{"|".join(RESTRICTED)}"}}) and on (cluster, namespace) '
            f'kube_namespace_labels{{{C}, {ENFORCE}="baseline"}}', "namespace", "kind", "name", "control")),
         hidden("B", INFO), sql(expr)],
        [WRAP("Controls"), NAMESPACE_LINK, count_col("Failed controls", AMBER_C, 130), width("Kind", 150)],
        "Nothing left: the baseline namespaces can enforce restricted")


def clusters_table():
    """Every framework on every cluster (Headlamp's Clusters view). SQL draws the bars; groupingToMatrix then turns
    the (framework, cluster) rows into one column per cluster, so a new cluster needs no change here."""
    return {"type": "table", "title": "Frameworks per cluster",
            "description": "Score of every framework on every cluster, as Kubescape computes it (Headlamp's Clusters "
                           "view). Not affected by the cluster and namespace selection.",
            "targets": [hidden("A", with_columns('max by (cluster, framework) (kubescape:posture_framework_score:avg'
                                                 '{framework!="unmapped"})', "cluster", "framework")),
                        sql(f"SELECT framework AS Framework, cluster, {score_bar('__value__')} AS Score FROM A "
                            "WHERE framework <> '-' ORDER BY framework, cluster")],
            "transformations": [
                {"id": "groupingToMatrix", "options": {"columnField": "cluster", "rowField": "Framework",
                                                       "valueField": "Score", "emptyValue": "empty"}},
                {"id": "organize", "options": {"renameByName": {"Framework\\cluster": "Framework"}}}],
            "fieldConfig": {"defaults": {
                "custom": {"align": "auto", "filterable": False,
                           "cellOptions": {"type": "markdown"}}},
                "overrides": [by("Framework", {"id": "custom.cellOptions", "value": {"type": "auto"}},
                                 {"id": "custom.width", "value": 200})]},
            "options": {"showHeader": True, "cellHeight": "sm", "sortBy": []}}

def banner(bg_sql, head_sql, sub_sql, right_sql):
    """A coloured status card as on the Vulnerabilities dashboard: big headline, sub-line, right-hand column; a
    minimum height keeps it level with the tiles next to it."""
    return (f"CONCAT('<div style=\"display:flex;gap:16px;align-items:center;background:', {bg_sql}, "
            "';color:#fff;padding:14px 18px;border-radius:8px;min-height:120px;box-sizing:border-box\">"
            "<div style=\"width:74%\"><div style=\"font-size:24px;font-weight:600\">', "
            f"{head_sql}, '</div><div style=\"font-size:13px;margin-top:4px\">', {sub_sql}, "
            "'</div></div><div style=\"width:26%;text-align:right;font-size:12px\">', "
            f"{right_sql}, '</div></div>')")


def status_panel():
    """The verdict of the posture alerts, like the Vulnerabilities verdict: grey when the scan or the exporter is
    stale, amber while PostureRegression fires (a critical or high control newly failing since yesterday), green
    otherwise. The alert is a warning, so this card is never red."""
    stale = 'alertname=~"KubescapePostureScanStale|KubescapeCveExporterFailing"'
    # CTE names must differ from the refIds (SQL names are case-insensitive): rg, not a.
    expr = f"""WITH rg AS (SELECT namespace FROM A WHERE __value__ > 0),
c AS (SELECT COUNT(*) AS n, GROUP_CONCAT(CASE namespace WHEN '-' THEN 'cluster-scoped' ELSE namespace END
    ORDER BY namespace SEPARATOR ', ') AS names FROM rg),
t AS (SELECT (SELECT __value__ FROM H) AS stale, (SELECT __value__ FROM L) AS age),
vv AS (SELECT c.*, t.*, CASE WHEN t.stale > 0 OR t.age < 0 THEN 1 ELSE 0 END AS unknown FROM c, t)
SELECT {banner(
        f"CASE WHEN unknown = 1 THEN '{NEUTRAL_C}' WHEN n > 0 THEN '{AMBER_C}' ELSE '{GREEN_C}' END",
        "CASE WHEN unknown = 1 THEN 'Data not current' WHEN n > 0 THEN CONCAT('Regressions: ', n, "
        "CASE WHEN n = 1 THEN ' namespace' ELSE ' namespaces' END) ELSE 'No regressions' END",
        "CASE WHEN unknown = 1 THEN 'the posture scan or kubescape-findings-exporter is failing: the scores may be "
        "outdated.' WHEN n > 0 THEN CONCAT('newly failing a critical or high control since yesterday: ', names, "
        "' (see New since yesterday)') "
        "ELSE 'nothing newly fails a critical or high control since yesterday' END",
        "CASE WHEN age < 0 THEN 'no scan data' WHEN age < 7200 THEN CONCAT('scanned ', "
        "CAST(FLOOR(age / 60) AS SIGNED), ' min ago') ELSE CONCAT('scanned ', CAST(FLOOR(age / 3600) AS SIGNED), "
        "' h ago') END")} AS Status
FROM vv"""
    return {**table(
        "Status", "The posture alerts of this cluster. Amber while PostureRegression fires: resources newly fail a "
        "critical or high control since yesterday (a rollout weakened the configuration); the namespaces are listed. "
        "Grey when KubescapePostureScanStale or KubescapeCveExporterFailing fires: the scores are not current. Green "
        "otherwise. Not narrowed by the namespace selection.",
        # A cluster-scoped finding has no namespace label: fill() names it "-" (shown as cluster-scoped).
        [hidden("A", fill(f'max by (namespace) (ALERTS{{alertstate="firing", {C}, alertname="PostureRegression"}})',
                          "namespace") + " or " + fill("vector(0)", "namespace")),
         hidden("H", f'count(ALERTS{{alertstate="firing", {C}, {stale}}}) or vector(0)'),
         hidden("L", f"(time() - max(kubescape_posture_last_scan_timestamp_seconds{{{C}}})) or vector(-1)"),
         sql(expr)],
        # dynamicHeight: the card is taller than a table row; a fixed row height clips it.
        [by("Status", {"id": "custom.cellOptions", "value": {"type": "markdown", "dynamicHeight": True}})], "No data"),
        "options": {"showHeader": False, "cellHeight": "md", "sortBy": []}}


def new_since_yesterday():
    """Every resource that PostureRegression alerts on, from the recording rule kubescape:posture_resource_failed:new
    (added 2026-11-18)."""
    placeholder = "vector(0)"
    for label in FAILED_LABELS:
        placeholder = fill(placeholder, label)
    new = fill(fill(f"max by ({', '.join(FAILED_LABELS)}) (kubescape:posture_resource_failed:new{{{C}}})", "namespace"),
               "binding")
    sev = ("CASE B.severity " + " ".join(f"WHEN {sql_str(s)} THEN {sql_str(chip(s.capitalize(), SEV_COLOR[s]))}"
                                         for s in ("critical", "high"))
           + f" ELSE {sql_str(chip('Unknown', '#8E8E8E', False))} END")
    expr = f"""SELECT CASE A.namespace WHEN '-' THEN 'cluster-scoped' ELSE A.namespace END AS Namespace, A.kind AS Kind,
  A.name AS Resource, CASE A.binding WHEN '-' THEN '' ELSE A.binding END AS Binding,
  {sev} AS Severity,
  A.control AS ID, COALESCE(B.name, '') AS Control,
  CASE B.severity WHEN 'critical' THEN 2 WHEN 'high' THEN 1 ELSE 0 END AS _rank
FROM A LEFT JOIN B ON B.control = A.control
WHERE A.__value__ > 0
ORDER BY _rank DESC, CASE A.namespace WHEN '-' THEN 1 ELSE 0 END, A.namespace, A.kind, A.name, A.control"""
    return table(
        "New since yesterday", "Every resource that fails a critical or high control now but did not fail it at any "
        "moment between 48 and 24 hours ago: what PostureRegression alerts on (recording rule "
        "kubescape:posture_resource_failed:new). Generated name suffixes (Crossplane provider revisions, Velero kopia "
        "Jobs) and node names are ignored in that comparison, so a renamed resource with the same findings is not new. "
        "A row disappears after about a day. Click an ID for what the control checks and how to fix it. Not narrowed "
        "by the namespace selection.",
        [hidden("A", f"{new} or {placeholder}"), hidden("B", INFO), sql(expr)],
        html("Severity") + [width("Severity", 100), CONTROL_LINK, width("Namespace", 200), width("Kind", 160)]
        + hide("_rank") + [by("Binding", {"id": "noValue", "value": " "})], "Nothing new since yesterday")


def all_tab():
    return rows([
        ("Overview", [
            (text("Kubescape scans the cluster's configuration against **frameworks** (CIS, NSA, ...): lists of "
                  "**controls** (checks). This tab compares the frameworks, the clusters and the namespaces; the "
                  "**CIS**, **NSA** and **Security** tabs show one framework each (its controls, the resources that "
                  "fail them, the compliance per namespace), as in Kubescape's Headlamp plugin."), 0, 0, 24, 2),
            (status_panel(), 0, 2, 12, 5),
            (score_stat("Compliance", "Score per framework as Kubescape computes it: per control passed / all "
                        "resources it was evaluated on, averaged over every control of the framework (a control "
                        "without resources on the cluster counts as 100%).",
                        [target(chr(ord("A") + i), f'kubescape:posture_framework_score:avg{{{C}, framework="{fw}"}}',
                                t) for i, (t, fw) in enumerate(TABS)], "value_and_name"), 12, 2, 12, 5),
        ], False, True),
        ("New since yesterday", [(new_since_yesterday(), 0, 0, 24, 9)], False, False),
        ("Namespaces", [(namespaces_table(TABS, "Compliance per namespace for each framework: passed checks / all "
                                          "checks, as Headlamp computes it, with the Pod Security Standard the "
                                          "namespace enforces and warns about. Click a namespace to show only that "
                                          "namespace."), 0, 0, 24, 11)], False, False),
        ("Frameworks per cluster", [(clusters_table(), 0, 0, 24, 15)], False, False),
        ("Path to restricted", [(restricted_table(), 0, 0, 24, 10)], False, False),
        ("Score over time", [(trend("Score over time", [target("A", ALL_SCORE, "{{framework}}", instant=False)]),
                              0, 0, 24, 8)], True, False),
    ])


# --- v2 dashboard -----------------------------------------------------------------------------------------------------


def rows(spec):
    """Stacks the sections' panels in one grid, each section below the previous one (no collapsible rows)."""
    stacked, offset = [], 0
    for _title, items, _collapse, _hide_header in spec:
        stacked += [(p, x, y + offset, w, h) for p, x, y, w, h in items]
        offset += max(y + h for _, _, y, _, h in items)
    return grid(stacked)


layout = {"kind": "TabsLayout", "spec": {"tabs": [
    {"kind": "TabsLayoutTab", "spec": {"title": "All", "layout": all_tab()}}]
    + [{"kind": "TabsLayoutTab", "spec": {"title": t, "layout": framework_tab(t, fw)}} for t, fw in TABS]}}

dashboard = {
    "apiVersion": "dashboard.grafana.app/v2",
    "kind": "Dashboard",
    "metadata": {"name": "kubescape-posture"},
    "spec": {
        "title": "Posture",
        "description": "Kubescape configuration scans, modelled on Kubescape's Headlamp plugin: compliance per "
                       "framework, CIS section, control, resource and namespace, with the Pod Security Standard of "
                       "each namespace, through kubescape-findings-exporter.",
        "tags": ["security", "kubescape"],
        "editable": True,
        "cursorSync": "Crosshair",
        "liveNow": False,
        "preload": False,
        # The other Kubescape dashboard, for the same cluster and namespaces (both have these two variables).
        "links": [{"title": "Vulnerabilities", "type": "link", "icon": "dashboard",
                   "tooltip": "CVEs of the running images, for this cluster",
                   "url": "/d/kubescape-vulnerabilities/vulnerabilities?var-cluster=${cluster}&${namespace:queryparam}",
                   "tags": [], "asDropdown": False, "targetBlank": False, "includeVars": False,
                   "keepTime": False}],
        "annotations": [],
        "timeSettings": {"timezone": "browser", "from": "now-7d", "to": "now", "autoRefresh": "5m",
                         "autoRefreshIntervals": ["5m", "15m", "30m", "1h", "2h", "1d"], "hideTimepicker": False,
                         "fiscalYearStartMonth": 0},
        "variables": [
            var("cluster", "Cluster", "label_values(kubescape_posture_last_scan_timestamp_seconds, cluster)",
                {"text": "", "value": ""}, False),
            var("namespace", "Namespace", f"label_values(kubescape_posture_control_resources{{{C}}}, namespace)",
                {"text": ["All"], "value": ["$__all"]}, True),
        ],
        "elements": elements,
        "layout": layout,
    },
}

with open(sys.argv[1], "w") as f:
    json.dump(dashboard, f, indent=2)
    f.write("\n")
