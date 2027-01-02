"""Expected panel output for the synthetic scenario in env/gen_metrics.py.

EXPECT maps (panel title, cluster, show[, ((var, value), ...)]) to a Spec:
- cols: the columns to compare, in order;
- rows: expected rows (tuples). A cell is compared to str(value) after HTML is stripped and whitespace collapsed;
  Has("a", "b") passes when every part occurs, in that order; Raw("x") checks the raw HTML; ANY skips the cell.
- exact: True (default) means the row count and order must match; False means the expected rows are a prefix.
"""
import html
import re
import time
from dataclasses import dataclass, field

ANY = object()


class Has:
    def __init__(self, *parts):
        self.parts = parts

    def ok(self, text, raw):
        i = 0
        for p in self.parts:
            i = text.find(p, i)
            if i < 0:
                return False
            i += len(p)
        return True

    def __repr__(self):
        return f"Has{self.parts}"


class Raw(Has):
    def ok(self, text, raw):
        return all(p in raw for p in self.parts)


class NoRaw(Has):
    """None of the parts in the raw HTML."""
    def ok(self, text, raw):
        return not any(p in raw for p in self.parts)


class Lacks(Has):
    """None of the parts in the text."""
    def ok(self, text, raw):
        return not any(p in text for p in self.parts)


class Ago(Has):
    """A time in milliseconds that is this many days ago, within an hour (the scenario is made when the stack
    starts)."""
    def __init__(self, days):
        self.days = days
        self.parts = (days,)

    def ok(self, text_, raw):
        try:
            return abs(time.time() - float(raw) / 1000 - self.days * 86400) <= 3600
        except ValueError:
            return False

    def __repr__(self):
        return f"Ago({self.days}d)"


class Near(Has):
    """A number within tol of value."""
    def __init__(self, value, tol=600):
        self.value, self.tol = value, tol
        self.parts = (value,)

    def ok(self, text_, raw):
        try:
            return abs(float(raw) - self.value) <= self.tol
        except ValueError:
            return False

    def __repr__(self):
        return f"Near({self.value}±{self.tol})"


@dataclass
class Spec:
    cols: list
    rows: list = field(default_factory=list)
    exact: bool = True


def text(v):
    if v is None:
        return ""
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", str(v))).replace("\xa0", " ")).strip()


def cell_ok(want, got):
    if want is ANY:
        return True
    if isinstance(want, Has):
        return want.ok(text(got), str(got))
    return text(got) == str(want)


# Show all fetches every image CVE only with a selection (on tool 9,000 rows, close to Grafana's SQL input limit
# on their own): ".+" selects every workload and still counts as one.
SEL = (("workload", ".+"),)

EXPECT = {
    # Show all without a selection: the lists stay empty and the tiles say what to do.
    ("CVEs", "lab", "all"): Spec(["CVE"], []),
    ("Exploitability", "lab", "all"): Spec(["Exploitability"], [(Has("select a namespace, workload, image or CVE"),)]),
    # --- Today ---
    ("Verdict", "lab", "relevant"): Spec(["Verdict"], [(Has(
        "Action needed: 2 workloads", "1 publicly exposed with a KEV CVE", "1 publicly exposed with a loaded critical",
        "2 with a fixable critical", "2 with a high EPSS", "1 with a critical without a fix"),)]),
    ("Verdict", "lab", "all"): Spec(["Verdict"], [(Raw("#E02F44"),)]),
    # Since yesterday: lab has a backfilled baseline a day ago (env/backfill.sh): litellm's alerts started, redis'
    # stopped; alloy's was pending a day ago, so it is not new. dev, tool and prod have no baseline.
    ("Verdict", "lab", "relevant", (("namespace", ".*"), ("workload", ".*"), ("__k", "since"))): Spec(
        ["Verdict"], [(Has("since yesterday: +1 new · 1 resolved"),)]),
    ("Verdict", "lab", "relevant", (("namespace", "monitoring"),)): Spec(["Verdict"], [(Lacks("since yesterday"),)]),
    ("Verdict", "lab", "relevant", (("namespace", "litellm"),)): Spec(["Verdict"], [(Has("since yesterday: +1 new"),)]),
    ("Verdict", "dev", "relevant", (("__k", "since"),)): Spec(["Verdict"], [(Lacks("since yesterday"),)]),
    ("Verdict", "tool", "relevant", (("__k", "since"),)): Spec(["Verdict"], [(Lacks("since yesterday"),)]),
    ("Verdict", "dev", "relevant"): Spec(["Verdict"], [(Has(
        "Attention: 2 workloads", "1 loads a KEV CVE (not exposed)", "2 with a fixable critical", "2 with a high EPSS",
        "1 with a critical without a fix"),)]),
    ("Verdict", "dev", "all"): Spec(["Verdict"], [(Raw("#FF9830"),)]),
    # Only a stale EPSS or KEV feed makes the exploit data old: dev's EPSS feed is 4 days old, tool's posture feed is.
    ("Verdict", "tool", "relevant"): Spec(["Verdict"], [(Has("No action needed"),)]),
    ("Verdict", "tool", "relevant", (("namespace", "keycloak"),)): Spec(["Verdict"], [(Lacks("exploit data is old"),)]),
    ("Verdict", "dev", "relevant", (("namespace", "litellm"),)): Spec(["Verdict"], [(Has("exploit data is old"),)]),
    ("Verdict", "tool", "all"): Spec(["Verdict"], [(Raw("#56A64B"),)]),
    ("Verdict", "prod", "relevant"): Spec(["Verdict"], [(Has("Data not current"),)]),
    ("Verdict", "prod", "all"): Spec(["Verdict"], [(Raw("#6E6E6E"),)]),
    # stage: alerts only pending (the first hour after a finding): grey, not green, and not "Data not current".
    ("Verdict", "stage", "relevant"): Spec(["Verdict"], [(Has(
        "Pending: 1 workload", "after an hour", "1 publicly exposed with a loaded critical", "1 with a high EPSS",
        # stage's EUVD feed is stale: the list of exploited CVEs may miss one.
        "exploit data is old"),)]),
    ("Verdict", "stage", "relevant", (("__k", "notcurrent"),)): Spec(["Verdict"], [(Lacks("Data not current",
                                                                                              "No action needed"),)]),
    ("Verdict", "stage", "all"): Spec(["Verdict"], [(Raw("#6E6E6E"),)]),
    # A namespace without the pending alerts is green again.
    ("Verdict", "stage", "relevant", (("namespace", "litellm"),)): Spec(["Verdict"], [(Has("No action needed"),)]),
    # All clusters: every cluster's verdict whatever Cluster is set to (the same rows from lab and from prod), worst first.
    ("All clusters", "lab", "relevant"): Spec(["Cluster", "Verdict"], [
        ("lab", "action needed: 2"), ("dev", "attention: 2"), ("sla", "attention: 1"), ("prod", "data not current"),
        ("stage", "pending: 1"), ("tool", "no action needed")]),
    ("All clusters", "prod", "relevant"): Spec(["Cluster", "Verdict"], [
        ("lab", "action needed: 2"), ("dev", "attention: 2"), ("sla", "attention: 1"), ("prod", "data not current"),
        ("stage", "pending: 1"), ("tool", "no action needed")]),
    ("All clusters", "lab", "all"): Spec(["Cluster", "Verdict"], [
        ("lab", Raw("#E02F44")), ("dev", Raw("#FF9830")), ("sla", Raw("#FF9830")), ("prod", Raw("#6E6E6E")),
        ("stage", Raw("#6E6E6E")), ("tool", Raw("#56A64B"))]),
    # sla: an exporter with SLA terms. keycloak's high CVE is 26 days past its 14 days: the overdue alert is a
    # warning, with its own words in the verdict.
    ("Verdict", "sla", "relevant"): Spec(["Verdict"], [(Has("Attention: 1 workload", "1 past the SLA deadline"),)]),
    ("Verdict", "sla", "all"): Spec(["Verdict"], [(Raw("#FF9830"),)]),
    ("Exposure status", "lab", "relevant"): Spec(["Exposure"], [(Has("Exposed: 1 workload"),)]),
    # rst: lab with other ways in. litellm is only reachable through a restricted entry, so its alerts are the
    # ...Restricted ones; alloy's entry has unknown access, which counts as public; keycloak has a public and a
    # restricted entry and gets the public alert only (1 behind a restricted entry, not 2).
    ("Verdict", "rst", "relevant"): Spec(["Verdict"], [(Has(
        "Action needed: 3 workloads", "1 behind a restricted entry with a KEV CVE",
        "2 publicly exposed with a loaded critical", "1 behind a restricted entry with a loaded critical"),)]),
    ("Verdict", "rst", "relevant", (("__k", "nopublickev"),)): Spec(["Verdict"], [(Lacks(
        "publicly exposed with a KEV CVE"),)]),
    ("Exposure status", "rst", "relevant"): Spec(["Exposure"], [(Has("Exposed: 3 workloads"),)]),
    # The to-do list counts the restricted KEV alert as KEV, like the public one.
    ("To do today", "rst", "relevant", (("namespace", "litellm"),)): Spec(["Workload", "Why"], [
        ("litellm/litellm", Has("KEV · EUVD · ransomware", "restricted")),]),
    ("Exposure status", "lab", "all"): Spec(["Exposure"], [(Raw("#E02F44"),)]),
    # The card takes the colour of the heaviest alert that fires: litellm only has the ...Restricted alerts, which
    # are warnings in the test rules; the whole cluster also has a critical ...Public alert.
    ("Exposure status", "rst", "relevant", (("namespace", "litellm"),)): Spec(["Exposure"], [
        (Has("Exposed: 1 workload"),)]),
    ("Exposure status", "rst", "all", (("namespace", "litellm"),)): Spec(["Exposure"], [(Raw("#FF9830"),)]),
    ("Exposure status", "rst", "all"): Spec(["Exposure"], [(Raw("#E02F44"),)]),
    ("Exposure status", "dev", "relevant"): Spec(["Exposure"], [(Has("Not exposed", "no exposed workloads"),)]),
    ("Exposure status", "tool", "relevant"): Spec(["Exposure"], [(Has("No exposed risk", "1 exposed workload"),)]),
    ("Exposure status", "tool", "all"): Spec(["Exposure"], [(Raw("#56A64B"),)]),
    ("Exposure status", "prod", "relevant"): Spec(["Exposure"], [(Has("Unknown"),)]),
    ("Exposure status", "stage", "relevant"): Spec(["Exposure"], [(Has("Exposure pending: 1 workload", "after an hour"),)]),
    ("Exposure status", "stage", "all"): Spec(["Exposure"], [(Raw("#6E6E6E"),)]),
    ("Funnel", "lab", "relevant"): Spec(
        ["n1", "n2", "n3", "n4", "f1", "f2", "f3", "f4", "c1", "c2", "c3", "c4", "Funnel"],
        [(9, 7, 3, 2, 6, 5, 3, 2, 5, 3, 1, 1, Has("−22%", "−57%", "−33%"))]),
    ("Funnel", "dev", "relevant"): Spec(["n4", "Funnel"], [(0, Has("nothing reachable", "no exposed workloads"))]),
    # Exposed workloads, none with an exploitable CVE: the foot says so instead of a check (the Exposure status card
    # can be red at the same time, for a non-exploitable critical).
    ("Funnel", "lab", "relevant", (("cve", "GHSA-r7q2-aaaa-bbbb"),)): Spec(["n4", "m", "Funnel"], [
        (0, 2, Has("none behind the 2 exposed workloads"))]),
    # Within one alert severity: the KEV row first, whatever the namespace sorts like.
    ("To do today", "dev", "relevant"): Spec(["Workload"], [("litellm/litellm",), ("monitoring/alloy",)]),
    # Severity as one segmented bar (critical, high, medium; "-" for none).
    # Share: the namespace's loaded CVEs (critical + high + medium) of the total over all namespaces (3, 4 and 1 of 8).
    ("Top namespaces", "lab", "relevant"): Spec(["Namespace", "Loaded", "Share"], [
        ("monitoring", "2 1 -", "38%"), ("litellm", "1 2 1", "50%"), ("keycloak", "- 1 -", "13%")]),
    ("Top namespaces", "lab", "all"): Spec(["Loaded"], [(Raw("#8F3BB8", "#E02F44"),)], exact=False),
    ("Most widespread", "lab", "relevant"): Spec(["CVE", "Workloads"], [("CVE-2026-1001", 1)], exact=False),
    # The alert-relevant rows of the Changes tab (since yesterday), first 8, in the same order: a change of the load
    # status only (same image) comes after the others.
    ("Changed since yesterday", "lab", "relevant"): Spec(["Workload", "CVE", "Reason"], [
        ("litellm/litellm", "CVE-2026-1001", Has("on KEV", "fix available")),
        ("monitoring/alloy", "CVE-2026-3003", Has("off KEV", "now critical")),
        ("litellm/litellm", "CVE-2026-0410", "new image"), ("monitoring/alloy", "CVE-2026-3002", "EPSS ≥ 10%,past SLA deadline"),
        ("litellm/litellm", "CVE-2026-1112", Has("EPSS < 10%")), ("litellm/litellm", "", "now exposed"),
        ("cache/redis", "", "no longer exposed"), ("cache/redis", "CVE-2026-0700", "workload gone")]),
    # Fixed at yesterday whatever Compare with says, like the verdict's line.
    ("Changed since yesterday", "lab", "relevant", (("since", "28d"),)): Spec(["CVE"], [(ANY,)] * 8),
    ("Changed since yesterday", "tool", "relevant"): Spec(["Workload", "Reason"], [("", Has("No data from"))]),
    ("Changed since yesterday", "dev", "relevant"): Spec(["Workload", "Reason"], [("", Has("No data from"))]),
    # The verdict's since-yesterday counts open the Changes tab with those workloads, and no other filter: Show and the
    # rest follow the variables at the top (seen 2026-11-19: a hidden change=alert read "Showing 0 of 0" under Show all).
    ("Verdict", "lab", "relevant", (("__k", "link"),)): Spec(["Verdict"], [(Raw(
        "dtab=changes", "var-since=1d", "var-namespace=cache"),)]),
    ("Verdict", "lab", "relevant", (("__k", "nochange"),)): Spec(["Verdict"], [(NoRaw("var-change="),)]),
    # Each category links to the Workloads tab with its workloads selected (KEVPublic: litellm only).
    ("Verdict", "lab", "relevant", (("__k", "catlink"),)): Spec(["Verdict"], [(Raw(
        "dtab=workloads", "var-namespace=litellm&var-workload=litellm\">1 publicly exposed with a KEV CVE"),)]),
    ("To do today", "lab", "relevant"): Spec(["Workload", "Container", "Why", "CVEs"], [
        ("litellm/litellm", "litellm", Has("KEV · EUVD · ransomware", "EPSS 93%", "public", "fixable critical"),
         "CVE-2026-1001 · +3 more"),
        ("monitoring/alloy", "alloy", Has("EPSS 20%", "fixable critical", "critical without fix"),
         "CVE-2026-3002 · +2 more")]),
    ("To do today", "tool", "relevant"): Spec(["Workload"], []),
    # The overdue chip says by how much; the CVE is listed although nothing else about it alerts (priority 7).
    ("To do today", "sla", "relevant"): Spec(["Workload", "Container", "Why", "CVEs"], [
        ("keycloak/keycloak", "keycloak", Has("restricted", "overdue 26d"), "CVE-2026-2102")]),
    # lab has a term for high CVEs only: alloy's is 12 hours past it, litellm's has time left. Without terms (tool)
    # nothing has the chip.
    ("To do today", "lab", "relevant", (("__k", "sla"),)): Spec(["Workload", "Why"], [
        ("litellm/litellm", Lacks("overdue")), ("monitoring/alloy", Has("overdue 12h"))]),
    # The to-do list follows the alerts, which know no CVE filter: every chip and CVE stays with a CVE selected.
    # More: the other loaded CVEs of the container (litellm has four), reached through the +N more link to the CVEs tab.
    ("To do today", "lab", "relevant", (("cve", "CVE-2026-3001"),)): Spec(["Workload", "Why", "CVEs"], [
        ("litellm/litellm", Has("KEV", "EPSS 93%", "public", "fixable critical"), "CVE-2026-1001 · +3 more"),
        ("monitoring/alloy", Has("fixable critical", "critical without fix"), "CVE-2026-3002 · +2 more")]),
    # The alert link: /d/kubescape-vulnerabilities/vulnerabilities?var-cluster=lab&var-namespace=litellm&var-workload=litellm
    ("To do today", "lab", "relevant", (("namespace", "litellm"), ("workload", "litellm"))): Spec(
        ["Workload"], [("litellm/litellm",)]),
    ("Top upgrades", "lab", "relevant"): Spec(["Image", "Fix", "Clears", "Workloads"], [
        ("alloy:v1.11.0", "stdlib go1.24.4 → 1.24.9", 2, 1),
        ("litellm:1.77.3", "golang.org/x/net 0.38.0 → 0.45.0", 2, 1),
        ("keycloak:26.4", "netty 4.1.100 → 4.1.118", 1, 1),
        ("litellm:1.77.3", "openssl 3.0.15 → 3.0.17", 1, 1)]),
    # --- Workloads ---
    # Loaded and all side by side per severity: the table no longer follows Show. KEV: loaded
    # KEV CVEs; EPSS: the highest EPSS of the loaded CVEs, KEV ones included. An init container gets a chip.
    ("Workloads", "lab", "relevant"): Spec(
        ["Namespace", "Workload", "Container", "Exposure", "KEV", "EPSS",
         "Loaded", "All", "Fixable"], [
            ("litellm", "litellm", "litellm", "public", "KEV ×1", "0.93", "1 2 1", "2 2 1", 3),
            ("monitoring", "alloy", "alloy", "internal", "", "0.2", "2 1 -", "2 1 -", 2),
            ("keycloak", "keycloak", "keycloak", "restricted", "", "0.05", "- 1 -", "1 1 -", 1),
            ("keycloak", "keycloak", Has("keycloak-init", "init"), "restricted", "", "", "- - -", "1 1 -", 0)]),
    # KEV, EPSS and Fixable follow Show, as the CVE list under the table. All: litellm's image has a fourth CVE with
    # a fix, and the init container, which loads nothing, has the EPSS of its image's CVE.
    ("Workloads", "lab", "all", (("__k", "shown"),)): Spec(["Workload", "Container", "KEV", "EPSS", "Fixable"], [
        ("litellm", "litellm", "KEV ×1", "0.93", 4), ("alloy", "alloy", "", "0.2", 2),
        ("keycloak", "keycloak", "", "0.05", 1), ("keycloak", Has("init"), "", "0.05", 1)]),
    ("Workloads", "lab", "all"): Spec(["Workload", "Container", "Loaded", "All"], [
        ("litellm", "litellm", "1 2 1", "2 2 1"), ("alloy", "alloy", "2 1 -", "2 1 -"),
        ("keycloak", "keycloak", "- 1 -", "1 1 -"), ("keycloak", Has("init"), "- - -", "1 1 -")]),
    # Top of the Workloads tab: loaded CVEs per severity (donut) and loaded of all.
    ("Loaded CVEs by severity", "lab", "relevant"): Spec(["Critical", "High", "Medium"], [(3, 4, 1)]),
    ("Loaded CVEs by severity", "lab", "relevant", (("namespace", "litellm"), ("workload", "litellm"))): Spec(
        ["Critical", "High", "Medium"], [(1, 2, 1)]),
    ("Loaded of all", "lab", "relevant"): Spec(["Summary"], [(Has("3 / 5", "4 / 4", "1 / 1"),)]),
    # The image of each CVE row links to the Images tab, where the upgrades now live.
    # Same table as the Upgrades tab; follows Show, so libxml2 (no loaded CVE) only shows with Show all.
    ("Upgrades for the selected images", "lab", "relevant", (("image", "litellm"),)): Spec(
        ["Fix", "Clears (loaded)", "Clears (all)"], [
            ("golang.org/x/net 0.38.0 → 0.45.0", "1 - 1", "1 - 1"), ("openssl 3.0.15 → 3.0.17", "- 1 -", "- 1 -")]),
    ("Upgrades for the selected images", "lab", "all", (("image", "litellm"),)): Spec(
        ["Fix", "Clears (loaded)", "Clears (all)"], [
            ("golang.org/x/net 0.38.0 → 0.45.0", "1 - 1", "1 - 1"), ("openssl 3.0.15 → 3.0.17", "- 1 -", "- 1 -"),
            ("libxml2 2.9.10 → 2.9.14", "- - -", "1 - -")]),
    # One fix version per row: the smallest above the installed version, not Grype's list per release line.
    ("CVEs of the selected workloads", "lab", "relevant", (("namespace", "monitoring"), ("workload", "alloy"))): Spec(
        ["CVE", "Image", "Fix", "Context"], [
            # alloy ran the same image a day ago (baseline), so none of its CVEs is new.
            ("CVE-2026-3002", "alloy:v1.11.0", "stdlib go1.24.4 → 1.24.6", ""),
            ("CVE-2026-3001", "alloy:v1.11.0", "stdlib go1.24.4 → 1.24.9", ""),
            ("CVE-2026-3003", "alloy:v1.11.0", "busybox 1.36.1 no fix", "")]),
    ("How it is reached", "lab", "relevant"): Spec(["Workload", "Via", "Gateway", "Hostname", "Access"], [
        ("litellm/litellm", "HTTPRoute", "gateway/public", "llm.apps.lab.example", "public"),
        ("keycloak/keycloak", "HTTPRoute", "gateway/internal", "sso.apps.lab.example", "restricted")]),
    ("CVEs of the selected workloads", "lab", "relevant"): Spec(["CVE", "Fix", "EPSS", "Context"], [
        ("CVE-2026-1001", "golang.org/x/net 0.38.0 → 0.45.0", "0.93",
         Has("KEV · EUVD · ransomware"))] + [(ANY, ANY, ANY, ANY)] * 7),
    # Other id schemes link to osv.dev, not to an NVD 404.
    ("CVEs", "lab", "all", (("cve", "CVE-2026-1111"),)): Spec(["Advisory"], [
        (Raw('href="https://nvd.nist.gov/vuln/detail/CVE-2026-1111"'),)]),
    # Show all: the loaded rows first, marked with a chip; the not-loaded ones (CVE-2026-1111, -2103) without.
    ("CVEs of the selected workloads", "lab", "all", SEL): Spec(["CVE", "Context"], [(ANY, Has("loaded"))] * 8
        + [("CVE-2026-1111", "new"), ("CVE-2026-2103", "new")]),
    ("CVEs of the selected workloads", "lab", "relevant", (("workload", "litellm"),)): Spec(
        ["Workload"], [("litellm",)] * 4),
    # --- Time picker: the range ends a day ago (backfilled lab state), so the dashboard shows that moment and says so.
    ("Verdict", "lab", "relevant", (("__to", "now-1d"),)): Spec(["Verdict"], [(Has("as of"),)]),
    ("Verdict", "lab", "relevant", (("__k", "now"),)): Spec(["Verdict"], [(Lacks("as of"),)]),
    ("Workloads", "lab", "relevant", (("__to", "now-1d"), ("namespace", "cache"))): Spec(["Workload"], [
        (Has("redis"),)], exact=False),
    # --- Changes (lab has a backfilled baseline a day ago; see env/gen_metrics.py "baseline") ---
    # Alert-relevant rows first, then: new and newly exploitable, fix available, exposure, resolved, a change of the
    # load status only (same image: a restart, seen on lab 2026-11-19); then severity.
    ("Changes", "lab", "relevant"): Spec(["Alert", "Workload", "Container", "CVE", "Reason"], [
        ("alert", "litellm/litellm", "litellm", "CVE-2026-1001", Has("on KEV", "fix available")),
        # Re-rated high → critical (starts a critical alert) and taken off KEV.
        ("alert", "monitoring/alloy", "alloy", "CVE-2026-3003", Has("off KEV", "now critical")),
        ("alert", "litellm/litellm", "litellm", "CVE-2026-0410", "new image"),
        # Its SLA deadline passed since yesterday too: that starts the overdue alert.
        ("alert", "monitoring/alloy", "alloy", "CVE-2026-3002", "EPSS ≥ 10%,past SLA deadline"),
        # EPSS fell below 10%: stops a HighEPSS alert.
        ("alert", "litellm/litellm", "litellm", "CVE-2026-1112", Has("EPSS < 10%", "fix available")),
        ("alert", "litellm/litellm", "", "", "now exposed"),
        ("alert", "cache/redis", "", "", "no longer exposed"),
        ("alert", "cache/redis", "redis", "CVE-2026-0700", "workload gone"),
        ("alert", "litellm/litellm", "litellm", "CVE-2026-0950", "fixed"),
        # Only the load status changed: the Change column says so, the Reason has nothing to add (seen 2026-11-19: "now
        # loaded" read three times on one row, in Change, Reason and Loaded).
        ("alert", "litellm/litellm", "litellm", "CVE-2026-1111", ""),
        ("alert", "monitoring/alloy", "alloy", "CVE-2026-3001", ""),
        # Not alert-relevant: high without exploit data, an exposure without a critical or KEV CVE.
        ("", "keycloak/keycloak", "keycloak", "CVE-2026-2102", "new workload"),
        ("", "litellm/litellm", "litellm", "GHSA-r7q2-aaaa-bbbb", "new image"),
        ("", "keycloak/keycloak", "", "", "now exposed")]),
    # Show all: the same rows. The comparison is on the findings (loaded CVEs), whatever Show is set to: keycloak's
    # CVE-2026-2103 (in the image, not loaded) is no row. It is on the CVEs tab with Show all, marked new.
    ("Changes", "lab", "all", SEL): Spec(["Alert", "Workload", "CVE", "Reason"], [
        ("alert", "litellm/litellm", "CVE-2026-1001", Has("on KEV", "fix available")),
        ("alert", "monitoring/alloy", "CVE-2026-3003", Has("off KEV", "now critical")),
        ("alert", "litellm/litellm", "CVE-2026-0410", "new image"),
        ("alert", "monitoring/alloy", "CVE-2026-3002", "EPSS ≥ 10%,past SLA deadline"),
        ("alert", "litellm/litellm", "CVE-2026-1112", Has("EPSS < 10%", "fix available")),
        ("alert", "litellm/litellm", "", "now exposed"),
        ("alert", "cache/redis", "", "no longer exposed"),
        ("alert", "cache/redis", "CVE-2026-0700", "workload gone"),
        ("alert", "litellm/litellm", "CVE-2026-0950", "fixed"),
        ("alert", "litellm/litellm", "CVE-2026-1111", ""),
        ("alert", "monitoring/alloy", "CVE-2026-3001", ""),
        ("", "keycloak/keycloak", "CVE-2026-2102", "new workload"),
        ("", "litellm/litellm", "GHSA-r7q2-aaaa-bbbb", "new image"),
        ("", "keycloak/keycloak", "", "now exposed")]),
    # The tiles do not follow Show either. New and resolved are CVEs that came or went with an image or a workload;
    # becoming loaded or no longer loaded in the same image has its own count (seen on lab 2026-11-19: restarted pods
    # read as 54 new CVEs while their images had not changed).
    ("Change summary", "lab", "all", SEL): Spec(["Summary"], [(Has(
        "3 new", "2 resolved", "2 load status changed", "2 newly exploitable", "2 fix available"),)]),
    # jobs/worker runs an image without a scan yet: its CVE of a day ago is not "fixed" (no data yet).
    ("Changes", "lab", "relevant", (("namespace", "jobs"),)): Spec(["CVE"], []),
    # No row for the init container, nor for the stale scan of digest b in litellm (CVE-2026-2102).
    ("Changes", "lab", "relevant", (("namespace", "litellm"),)): Spec(["Container", "CVE"], [
        (ANY, Lacks("CVE-2026-2102"))] * 7),
    ("Changes", "lab", "relevant", (("namespace", "keycloak"),)): Spec(["Container"], [
        (Lacks("keycloak-init"),)] * 2),
    # One way to narrow the table: the column filters (Change, Reason, Alert, Loaded, Exposure). The Change column
    # says what kind of change a row is, the same word in both Show modes (2026-11-19: a hidden change variable set by
    # links stayed in the URL and narrowed the table under "Show all").
    ("Changes", "lab", "relevant", (("__k", "kind"),)): Spec(["CVE", "Change"], [
        ("CVE-2026-1001", "changed"), ("CVE-2026-3003", "changed"), ("CVE-2026-0410", "new"),
        ("CVE-2026-3002", "changed"), ("CVE-2026-1112", "changed"), ("", "exposure"), ("", "exposure"),
        ("CVE-2026-0700", "resolved"), ("CVE-2026-0950", "resolved"), ("CVE-2026-1111", "no longer loaded"),
        ("CVE-2026-3001", "now loaded"),
        ("CVE-2026-2102", "new"), ("GHSA-r7q2-aaaa-bbbb", "new"), ("", "exposure")]),
    ("Changes", "lab", "all", (("__k", "kind"),) + SEL): Spec(["CVE", "Change"], [
        ("CVE-2026-1001", "changed"), ("CVE-2026-3003", "changed"), ("CVE-2026-0410", "new"),
        ("CVE-2026-3002", "changed"), ("CVE-2026-1112", "changed"), ("", "exposure"), ("", "exposure"),
        ("CVE-2026-0700", "resolved"), ("CVE-2026-0950", "resolved"), ("CVE-2026-1111", "no longer loaded"),
        ("CVE-2026-3001", "now loaded"),
        ("CVE-2026-2102", "new"), ("GHSA-r7q2-aaaa-bbbb", "new"), ("", "exposure")]),
    # An old link with var-change narrows nothing and the summary has no filter line.
    ("Changes", "lab", "relevant", (("change", "alert"),)): Spec(["CVE"], [(ANY,)] * 14),
    # Severity: resolved rows by their severity a day ago; exposure rows only for workloads with such a CVE.
    ("Changes", "lab", "relevant", (("severity", "critical"),)): Spec(["Severity", "Workload", "CVE"], [
        ("critical", "litellm/litellm", "CVE-2026-1001"),
        # High a day ago, critical now: a severity change, not a new CVE.
        ("critical", "monitoring/alloy", "CVE-2026-3003"), ("", "litellm/litellm", ""), ("", "cache/redis", ""), ("critical", "cache/redis", "CVE-2026-0700"),
        ("critical", "litellm/litellm", "CVE-2026-0950"), ("critical", "litellm/litellm", "CVE-2026-1111"),
        ("critical", "monitoring/alloy", "CVE-2026-3001")]),
    # The fix in the installed release line (Grype lists one per line, "1.24.6,1.25.1"), not the last one listed
    # (seen on real lab data 2026-11-18: go1.25.11 → 1.27.0-rc.3).
    ("Changes", "lab", "relevant", (("cve", "CVE-2026-3002"),)): Spec(["Package"], [(Has("go1.24.4", "1.24.6"),)]),
    ("Change summary", "lab", "relevant", (("change", "alert"),)): Spec(["Summary"], [(Lacks("Showing", "only"),)]),
    # One row per container and CVE, whatever the number of packages (seen on lab 2026-11-18: a Cilium bump read
    # "12 new" for 4 CVEs in split krb5 libraries).
    ("Changes", "lab", "relevant", (("cve", "CVE-2026-0950"),)): Spec(["Package", "Reason"], [
        (Has("libssl3", "+1 more"), "fixed")]),
    # Tiles count CVE rows only (no exposure rows).
    # The comparison names both moments (the end of the time range) and the exporter list the end shows.
    ("Change summary", "lab", "relevant", (("__k", "range"),)): Spec(["Summary"], [(Has(
        "Compared", "→", "UTC", "exporter list of"),)]),
    ("Change summary", "lab", "relevant"): Spec(["Summary"], [(Has(
        "3 new", "2 resolved", "2 load status changed", "2 newly exploitable", "2 fix available"),)]),
    # The guard: no exporter data at the comparison moment, so nothing is classified (never all "new workload").
    ("Change summary", "lab", "relevant", (("since", "28d"),)): Spec(["Summary"], [(Has("No data from"),)]),
    ("Changes", "lab", "relevant", (("since", "28d"),)): Spec(["CVE"], []),
    ("Change summary", "tool", "relevant"): Spec(["Summary"], [(Has("No data from"),)]),
    # old: a day ago the exporter did not serve kubescape_workload_finding yet, which the comparison reads.
    ("Change summary", "old", "relevant"): Spec(["Summary"], [(Has("No data from"),)]),
    ("Changes", "old", "relevant"): Spec(["CVE"], []),
    ("Changed since yesterday", "old", "relevant"): Spec(["Workload", "Reason"], [("", Has("No data from"))]),
    ("Change summary", "prod", "relevant"): Spec(["Summary"], [(Has("No data from"),)]),
    ("Change summary", "dev", "relevant"): Spec(["Summary"], [(Has("No data from"),)]),
    ("Changes", "dev", "relevant"): Spec(["CVE"], []),
    ("Changes", "tool", "relevant"): Spec(["CVE"], []),
    # prod has exporter data a day ago but no kube-state-metrics: still nothing to compare with.
    ("Changes", "prod", "relevant"): Spec(["CVE"], []),
    # --- CVEs ---
    ("CVEs", "lab", "relevant"): Spec(["CVE"], [(c,) for c in (
        "CVE-2026-1001", "CVE-2026-3002", "CVE-2026-0410", "CVE-2026-2102", "CVE-2026-3001", "CVE-2026-3003",
        "GHSA-r7q2-aaaa-bbbb", "CVE-2026-1112")]),
    ("CVEs", "lab", "all", SEL): Spec(["CVE"], [(ANY,)] * 10),
    # The Severity variable narrows every CVE panel (here: critical only).
    ("CVEs", "lab", "relevant", (("severity", "critical"),)): Spec(["CVE"], [
        ("CVE-2026-1001",), ("CVE-2026-3001",), ("CVE-2026-3003",)]),
    ("Workloads", "lab", "relevant", (("severity", "critical"),)): Spec(["Workload", "Loaded", "All"], [
        ("litellm", "1 - -", "2 - -")], exact=False),
    ("CVEs by severity", "lab", "all", (("severity", "critical|high"),) + SEL): Spec(["Critical", "High", "Medium"], [
        (5, 4, 0)]),
    ("CVEs", "lab", "relevant", (("cve", "GHSA-r7q2-aaaa-bbbb"),)): Spec(["Advisory"], [
        (Raw('href="https://github.com/advisories/GHSA-r7q2-aaaa-bbbb"'),)]),
    # KEV, EPSS, Fix and Exposure in their own columns, like Workloads; severity as a stripe in the CVE cell.
    # The chip names the lists that have the CVE (KEV: CISA's catalog, EUVD: ENISA's list); ransomware: CISA knows
    # ransomware campaigns use it.
    ("CVEs", "lab", "relevant", (("cve", "CVE-2026-1001"),)): Spec(
        ["CVE", "Advisory", "KEV", "EPSS", "Fix", "Workloads", "Exposure"], [
            ("CVE-2026-1001", Raw("https://nvd.nist.gov/vuln/detail/CVE-2026-1001"), "KEV · EUVD · ransomware",
             "0.93", "golang.org/x/net 0.38.0 → 0.45.0", 1, "public")]),
    # Fix: per package the installed version, an arrow and the smallest fixed version above it; "no fix" without one.
    ("CVEs", "lab", "relevant", (("cve", "CVE-2026-3001"),)): Spec(["CVE", "Fix", "Exposure"], [
        ("CVE-2026-3001", "stdlib go1.24.4 → 1.24.9", "internal")]),
    ("CVEs", "lab", "relevant", (("cve", "CVE-2026-3003"),)): Spec(["Fix"], [("busybox 1.36.1 no fix",)]),
    # Published: the day the CVE was published, as a time the table shows as a date. The deadlines are on the SLA tab.
    ("CVEs", "sla", "relevant"): Spec(["CVE", "published"], [("CVE-2026-2102", Ago(40))]),
    ("CVEs", "lab", "relevant", (("cve", "CVE-2026-1001"), ("__k", "dates"))): Spec(["CVE", "published"], [
        ("CVE-2026-1001", Ago(40))]),
    # No publication date yet: empty.
    ("CVEs", "lab", "relevant", (("cve", "CVE-2026-3003"), ("__k", "dates"))): Spec(["published"], [("",)]),
    # A deadline that passed long before the comparison moment is no change.
    ("Changes", "sla", "relevant"): Spec(["CVE"], []),
    # An exporter that knows no dates: every row is there, the column is empty.
    ("CVEs", "tool", "relevant"): Spec(["CVE", "published"], [("CVE-2026-2102", "")]),
    # --- SLA ---
    # sla: keycloak's high CVE, published 40 days ago, is 26 days past its 14 days: red, and first.
    ("SLA summary", "sla", "relevant"): Spec(["Summary"], [(Has("1 overdue", "0 due within 7 days", "0 on track"),)]),
    ("SLA deadlines", "sla", "relevant"): Spec(
        ["Status", "Time", "deadline", "start", "Term", "Severity", "Workload", "Container", "CVE", "published",
         "fixseen"], [
            ("overdue", "26d over", Ago(26), Ago(40), "high", "high", "keycloak/keycloak", "keycloak",
             "CVE-2026-2102", Ago(40), Ago(5))]),
    ("SLA deadlines", "sla", "relevant", (("__k", "red"),)): Spec(["Time"], [(Raw("#E02F44"),)]),
    # lab: a term for high CVEs only. alloy's is half a day over it, the others have half a day left: orange.
    ("SLA summary", "lab", "relevant"): Spec(["Summary"], [(Has("1 overdue", "3 due within 7 days", "0 on track"),)]),
    ("SLA deadlines", "lab", "relevant"): Spec(["Status", "Time", "Term", "Workload", "CVE"], [
        ("overdue", "12h over", "high", "monitoring/alloy", "CVE-2026-3002"),
        ("due soon", "11h left", "high", ANY, ANY), ("due soon", "11h left", "high", ANY, ANY),
        ("due soon", "11h left", "high", ANY, ANY)]),
    # The Severity filter narrows it: lab has no deadline for a critical CVE.
    ("SLA deadlines", "lab", "relevant", (("severity", "critical"),)): Spec(["CVE"], []),
    # tool: an exporter without SLA terms. The tab is hidden there (a hidden variable, checked in a browser); opened
    # through a link it says why it is empty.
    ("SLA summary", "tool", "relevant"): Spec(["Summary"], [
        (Has("No finding in this selection has an SLA deadline"),)]),
    ("SLA deadlines", "tool", "relevant"): Spec(["CVE"], []),
    # Name columns are plain text (data links), so the column filter shows IDs; severity is its own stripe column.
    ("CVEs", "lab", "relevant", (("cve", "CVE-2026-2102"),)): Spec(["sev", "CVE"], [("high", "CVE-2026-2102")]),
    ("CVEs by severity", "lab", "relevant"): Spec(["Critical", "High", "Medium"], [(3, 4, 1)]),
    ("CVEs by severity", "lab", "all", SEL): Spec(["Critical", "High", "Medium"], [(5, 4, 1)]),
    ("Exploitability", "lab", "relevant"): Spec(["Exploitability"], [
        (Has("1", "on KEV", "3", "EPSS ≥ 10%", "6", "with a fix", "5", "exposed"),)]),
    ("Where it is loaded", "lab", "relevant", (("cve", "CVE-2026-3002"),)): Spec(
        ["Namespace", "Workload", "Container", "Image", "Fix", "Exposure"], [
            ("monitoring", "alloy", "alloy", "alloy:v1.11.0", "stdlib go1.24.4 → 1.24.6", "internal")]),
    # --- Images ---
    ("Images", "lab", "relevant"): Spec(
        ["Image", "Loaded", "All", "Fixable", "Workloads"], [
            ("alloy:v1.11.0", "2 1 -", "2 1 -", 2, 1),
            ("litellm:1.77.3", "1 2 1", "2 2 1", 3, 1),
            ("keycloak:26.4", "- 1 -", "1 1 -", 1, 1)]),
    ("Findings of the selected images", "lab", "relevant", (("image", "litellm"),)): Spec(
        ["CVE", "EPSS"], [("CVE-2026-1001", "0.93")] + [(ANY, ANY)] * 3),
    ("Findings of the selected images", "lab", "relevant", (("image", "litellm"), ("cve", "CVE-2026-0410"))): Spec(
        ["CVE", "Fix"], [("CVE-2026-0410", "openssl 3.0.15 → 3.0.17")]),
    ("Findings of the selected images", "lab", "all", (("image", "litellm"),)): Spec(
        ["CVE", "Context"], [(ANY, Has("loaded"))] * 4 + [("CVE-2026-1111", "new")]),
    # --- Upgrades ---
    # Same style as Workloads and CVEs: the CVEs a bump clears as severity bars (loaded solid, all tinted), KEV first,
    # then loaded criticals, loaded total, all total and exposure.
    ("Upgrades", "lab", "relevant"): Spec(
        ["Image", "Fix", "Clears (loaded)", "Clears (all)", "KEV", "EPSS", "Exposure", "Workloads"], [
            ("litellm:1.77.3", "golang.org/x/net 0.38.0 → 0.45.0", "1 - 1", "1 - 1", "KEV ×1", "0.93", "public", 1),
            ("alloy:v1.11.0", "stdlib go1.24.4 → 1.24.9", "1 1 -", "1 1 -", "", "0.2", "internal", 1),
            ("litellm:1.77.3", "openssl 3.0.15 → 3.0.17", "- 1 -", "- 1 -", "", "0.12", "public", 1),
            ("keycloak:26.4", "netty 4.1.100 → 4.1.118", "- 1 -", "- 1 -", "", "0.05", "restricted", 1)]),
    # KEV and EPSS follow Show like the rows: the bump that only clears a CVE nothing loads has that CVE's EPSS.
    ("Upgrades", "lab", "all"): Spec(["Image", "Fix", "Clears (loaded)", "Clears (all)", "EPSS"], [
        (ANY,) * 5] * 4 + [("litellm:1.77.3", "libxml2 2.9.10 → 2.9.14", "- - -", "1 - -", "0.01")]),
    # Fixable follows Show too: litellm's image has a fourth CVE with a fix, which nothing loads.
    ("Images", "lab", "all"): Spec(["Image", "Fixable"], [
        ("alloy:v1.11.0", 2), ("litellm:1.77.3", 4), ("keycloak:26.4", 1)]),
    ("Upgrades", "tool", "relevant"): Spec(["Image", "Fix"], [("keycloak:26.4", "netty 4.1.100 → 4.1.118")]),
    # By package: the bumps per package over all images, KEV first, then loaded criticals. The scenario has no package shared
    # by two images; the merge over images (Images > 1, "N versions", the highest target) is checked on real lab data.
    ("By package", "lab", "relevant"): Spec(["Fix", "Images", "Workloads", "Clears (loaded)", "Clears (all)", "KEV"], [
        ("golang.org/x/net 0.38.0 → 0.45.0", 1, 1, "1 - 1", "1 - 1", "KEV ×1"), ("stdlib go1.24.4 → 1.24.9", 1, 1, "1 1 -", "1 1 -"),
        ("netty 4.1.100 → 4.1.118", 1, 1, "- 1 -", "- 1 -"), ("openssl 3.0.15 → 3.0.17", 1, 1, "- 1 -", "- 1 -")]),
    ("By package", "lab", "all"): Spec(["Fix", "Images", "Workloads", "Clears (loaded)", "Clears (all)"], [
        ("golang.org/x/net 0.38.0 → 0.45.0", 1, 1, "1 - 1", "1 - 1"), ("stdlib go1.24.4 → 1.24.9", 1, 1, "1 1 -", "1 1 -"),
        ("netty 4.1.100 → 4.1.118", 1, 1, "- 1 -", "- 1 -"), ("openssl 3.0.15 → 3.0.17", 1, 1, "- 1 -", "- 1 -"),
        ("libxml2 2.9.10 → 2.9.14", 1, 1, "- - -", "1 - -")]),
    ("Fixable CVEs by severity", "lab", "relevant"): Spec(["Critical", "High", "Medium"], [(2, 3, 1)]),
    # The donut legends: severity (or access) order, not by value (Grafana's own legend put High before Critical).
    ("Per severity", "lab", "relevant"): Spec(["Legend"], [(Has("Critical 3 38%", "High 4 50%", "Medium 1 13%"),)]),
    ("Fixable per severity", "lab", "relevant"): Spec(["Legend"], [(Has("Critical 2 33%", "High 3 50%",
                                                                         "Medium 1 17%"),)]),
    ("Per access", "lab", "relevant"): Spec(["Legend"], [(Has("Public 1 50%", "Restricted 1 50%", "Unknown 0 0%"),)]),
    # An empty selection gives no row, so a severity donut shows its message instead of an empty ring.
    ("Fixable CVEs by severity", "tool", "relevant", (("severity", "critical"),)): Spec(["Critical"], []),
    ("Loaded CVEs by severity", "tool", "relevant", (("severity", "critical"),)): Spec(["Critical"], []),
    ("CVEs by severity", "tool", "relevant", (("severity", "critical"),)): Spec(["Critical"], []),
    ("Fixable CVEs by severity", "lab", "all", SEL): Spec(["Critical", "High", "Medium"], [(3, 3, 1)]),
    ("Fix coverage", "lab", "relevant"): Spec(["Coverage"], [
        (Has("6", "/ 8", "with a fix", "1", "/ 1", "KEV with a fix", "4", "bumps in 3 images", "1",
             "critical without a fix"),)]),
    # Loaded critical and high CVEs without any fixed version, critical first, then the most exposed.
    ("No fix yet", "lab", "relevant"): Spec(["sev", "CVE", "Package", "KEV", "Exposure", "Workloads"], [
        ("critical", "CVE-2026-3003", "busybox 1.36.1 no fix", "", "internal", "monitoring/alloy"),
        ("high", "GHSA-r7q2-aaaa-bbbb", "pyyaml 6.0 no fix", "", "public", "litellm/litellm")]),
    ("No fix yet", "lab", "all", SEL): Spec(["CVE", "Exposure", "Workloads"], [
        ("CVE-2026-2103", "restricted", "keycloak/keycloak"), ("CVE-2026-3003", "internal", "monitoring/alloy"),
        ("GHSA-r7q2-aaaa-bbbb", "public", "litellm/litellm")]),
    # --- Exposure ---
    # Same style as the other tabs: exposed workloads per access (donut) and the risk the critical alerts look at.
    ("Exposed workloads by access", "lab", "relevant"): Spec(["Public", "Restricted", "Unknown"], [(1, 1, 0)]),
    # Nothing exposed: no row, so the donut shows its "Not exposed" message instead of an empty ring.
    ("Exposed workloads by access", "dev", "relevant"): Spec(["Public"], []),
    # Nothing exposed: zeros are grey, not alarm-red, and the line under the tiles says so.
    ("Risk behind the entry points", "dev", "relevant"): Spec(["Risk"], [
        (Raw('color:#6E6E6E">0<', "No workload can be reached from outside the cluster"),)]),
    ("Risk behind the entry points", "lab", "relevant"): Spec(["Risk"], [
        (Has("2", "/ 4", "workloads exposed", "1", "with a loaded KEV", "1", "with a loaded critical", "1",
             "with EPSS ≥ 10%"),)]),
    ("Risk behind the entry points", "tool", "relevant"): Spec(["Risk"], [
        (Has("1", "/ 1", "workloads exposed", "0", "with a loaded KEV", "0", "with a loaded critical", "0"),)]),
    ("Risk behind the entry points", "lab", "all"): Spec(["Risk"], [(Raw('color:#E02F44">1<'),)]),
    # Every big-number tile: grey at zero (here: tool has no KEV, no high EPSS and no exposure).
    ("Exploitability", "tool", "relevant"): Spec(["Exploitability"], [(Raw('color:#6E6E6E">0<'),)]),
    # One row per exposed workload, like the Workloads table: KEV first, then the most open access, then criticals.
    ("Exposed workloads", "lab", "relevant"): Spec(
        ["Namespace", "Workload", "Access", "Entry points", "Loaded", "KEV", "EPSS", "Fixable"], [
            ("litellm", "litellm", "public", "llm.apps.lab.example", "1 2 1", "KEV ×1", "0.93", 3),
            ("keycloak", "keycloak", "restricted", "sso.apps.lab.example", "- 1 -", "", "0.05", 1)]),
    ("Exposed workloads", "dev", "relevant"): Spec(["Workload"], []),
    ("Entry points", "lab", "relevant"): Spec(["Workload", "Via", "Gateway", "Hostname", "Access"], [
        ("litellm/litellm", "HTTPRoute", "gateway/public", "llm.apps.lab.example", "public"),
        ("keycloak/keycloak", "HTTPRoute", "gateway/internal", "sso.apps.lab.example", "restricted")]),
    ("Entry points", "lab", "all"): Spec(["Access"], [(Raw("#3274D9"),)], exact=False),
    ("Entry points", "tool", "relevant"): Spec(["Workload"], [("keycloak/keycloak",)]),
    # --- Trends and data ---
    # Ages as coloured numbers like the tiles elsewhere: green, red once the matching alert would fire; the threshold
    # under each number.
    ("Data health", "lab", "relevant"): Spec(["Health"], [
        (Has("EPSS data age", "24.", "hours", "red after 3 days", "KEV data age", "2.0 days", "red after 14 days",
             "Exporter last list", "red after 75 min", "Last daily scan", "1.", "hours", "red after 26 hours",
             "Feed downloads", "red after 3 days"),)]),
    ("Data health", "lab", "all"): Spec(["Health"], [(Raw("#56A64B"),)]),
    # Running images without any Kubescape scan: none in the scenario, so a green 0.
    ("Data health", "lab", "relevant", (("severity", "critical"),)): Spec(["Health"], [
        (Has("Images not scanned", "1", "running images without a scan"),)]),
    # jobs/worker runs worker:1.1, which Kubescape has not scanned yet.
    ("Not scanned", "lab", "relevant"): Spec(["Workload"], [("worker",)]),
    # prod: the exporter's last list is two hours old, so that number is red.
    ("Data health", "prod", "relevant"): Spec(["Health"], [(Raw('#E02F44">2.0 hours'),)]),
    # Daily bars: local Prometheus has minutes of history, a 1d step gives no point here, so only "runs without
    # error" is checked; the bars are checked against the central Prometheus.
    ("Loaded CVEs, last 30 days", "lab", "relevant"): Spec([], [], exact=False),
    ("All CVEs in the running images, last 30 days", "lab", "relevant"): Spec([], [], exact=False),
    # Local Prometheus has minutes of history, a 1d step gives no point here: only "runs without error" is checked.
    ("New and resolved per day", "lab", "relevant"): Spec([], [], exact=False),
}


def check(results):
    problems = []
    for key, spec in EXPECT.items():
        rows = results.get(key)
        name = f"{key[0]}[{','.join(str(k) for k in key[1:])}]"
        if rows is None:
            problems.append(f"{name}: panel missing")
            continue
        if rows and isinstance(rows[0], str):
            problems.append(f"{name}: query error {rows}")
            continue
        missing = [c for c in spec.cols if rows and c not in rows[0]]
        if missing:
            problems.append(f"{name}: columns {missing} not in {list(rows[0])}")
            continue
        if (spec.exact and len(rows) != len(spec.rows)) or len(rows) < len(spec.rows):
            problems.append(f"{name}: {len(rows)} rows, want {len(spec.rows)}: "
                            f"{[[text(r.get(c)) for c in spec.cols] for r in rows]}")
            continue
        for i, want in enumerate(spec.rows):
            got = [rows[i].get(c) for c in spec.cols]
            if not all(cell_ok(w, g) for w, g in zip(want, got)):
                problems.append(f"{name}: row {i}: got {[text(g) for g in got]}, want {list(want)}")
    return problems
