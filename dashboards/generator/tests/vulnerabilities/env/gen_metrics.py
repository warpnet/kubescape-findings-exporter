"""Prints the synthetic scenario of one cluster (lab, dev, tool, prod, stage, sla, old, rst or big) in Prometheus text
format; a second argument "exporter" prints only kubescape-findings-exporter's series (lab's second scrape: an
exporter restart), "baseline"
prints the cluster's state a day ago as OpenMetrics with a sample every minute from now-26h to now-22h, for
env/backfill.sh (lab: one case of every Changes reason; prod: the exporter only, a partial baseline). Each workload,
CVE and comment below names the case it covers; checks/expect.py holds what the dashboard must show for it.
Timestamps are relative to now: run it again before every check run (run_queries.py does)."""
import sys
import time

cluster = sys.argv[1]
now = int(time.time())
D = {k: "sha256:" + k * 64 for k in "abcdef98"}  # hex only: the digest regex needs [0-9a-f]
IMAGES = {"a": ("litellm", "1.77.3"), "b": ("keycloak", "26.4"), "c": ("alloy", "v1.11.0"), "d": ("nginx", "1.29")}
WORKLOADS = [  # namespace, workload, kind, workload_type, container, pod, digest key
    ("litellm", "litellm", "Deployment", "deployment", "litellm", "litellm-6d9f-x2x4q", "a"),
    ("keycloak", "keycloak", "StatefulSet", "statefulset", "keycloak", "keycloak-0", "b"),
    ("monitoring", "alloy", "DaemonSet", "daemonset", "alloy", "alloy-k8x2p", "c"),
]
EXPOSURE = [  # namespace, workload, kind, via, gateway, hostname, access
    ("litellm", "litellm", "Deployment", "HTTPRoute", "gateway/public", "llm.apps.lab.example", "public"),
    ("keycloak", "keycloak", "StatefulSet", "HTTPRoute", "gateway/internal", "sso.apps.lab.example", "restricted"),
]
CVES = [  # cve, digest, severity, package, version, fixed_version, relevant, epss, kev
    ("CVE-2026-1001", "a", "critical", "golang.org/x/net", "0.38.0", "0.45.0", True, 0.93, True),
    ("CVE-2026-0410", "a", "high", "openssl", "3.0.15", "3.0.17", True, 0.12, False),
    ("GHSA-r7q2-aaaa-bbbb", "a", "high", "pyyaml", "6.0", "", True, None, False),
    ("CVE-2026-1111", "a", "critical", "libxml2", "2.9.10", "2.9.14", False, 0.01, False),
    ("CVE-2026-1112", "a", "medium", "golang.org/x/net", "0.38.0", "0.45.0", True, None, False),
    ("CVE-2026-2102", "b", "high", "netty", "4.1.100", "4.1.118", True, 0.05, False),
    ("CVE-2026-2103", "b", "critical", "jackson", "2.15.0", "", False, None, False),
    # Grype lists one fixed version per Go release line; the needed target is the highest of each CVE's smallest fix
    # above the installed version: 1.24.9 here.
    # Grype writes the Go stdlib version with a "go" prefix.
    ("CVE-2026-3001", "c", "critical", "stdlib", "go1.24.4", "1.23.12,1.24.9", True, None, False),
    ("CVE-2026-3002", "c", "high", "stdlib", "go1.24.4", "1.24.6,1.25.1", True, 0.20, False),
    ("CVE-2026-3003", "c", "critical", "busybox", "1.36.1", "", True, None, False),
    ("CVE-2026-9999", "d", "critical", "zlib", "1.2.11", "1.2.13", False, None, False),
]
if cluster == "dev":  # dev: lab without any exposure, so KEV is a warning and nothing is exposed
    EXPOSURE = []
if cluster == "rst":
    # rst: lab with other ways in, for the ...Public and ...Restricted alerts. litellm (a loaded KEV critical) only
    # through a restricted entry; keycloak through a public and a restricted one, and here it loads its critical, so
    # it must get the public alert and not the restricted one; alloy (loaded criticals) through an entry whose
    # access is unknown, which counts as public.
    CVES = [c[:6] + (True,) + c[7:] if c[0] == "CVE-2026-2103" else c for c in CVES]
    EXPOSURE = [
        ("litellm", "litellm", "Deployment", "HTTPRoute", "gateway/internal", "llm.apps.rst.example", "restricted"),
        ("keycloak", "keycloak", "StatefulSet", "HTTPRoute", "gateway/public", "sso.rst.example", "public"),
        ("keycloak", "keycloak", "StatefulSet", "HTTPRoute", "gateway/internal", "sso.apps.rst.example", "restricted"),
        ("monitoring", "alloy", "DaemonSet", "Service", "", "", "unknown"),
    ]
if cluster not in ("lab", "dev", "rst"):  # tool and prod: keycloak only, with only CVE-2026-2102
    WORKLOADS = [w for w in WORKLOADS if w[1] == "keycloak"]
    EXPOSURE = [e for e in EXPOSURE if e[1] == "keycloak"]
    CVES = [c for c in CVES if c[0] == "CVE-2026-2102"]
    IMAGES = {"b": IMAGES["b"]}

baseline = len(sys.argv) > 2 and sys.argv[2] == "baseline"
if cluster == "big":
    # A cluster of real size, generated: for timing the panels (run_queries.py --time), not for expectations. 50
    # images of 150 CVE rows each (7,500), 13 of them loaded, 125 workload containers (1,600 loaded rows), a CVE in
    # 30 on KEV, an EPSS score for every CVE, 40 exposed workloads. Neighbouring images share a third of their CVEs.
    # Not larger: with 60 images the Changes panels pass Grafana's limit of 100,000 input cells per SQL expression.
    # A day ago a few things differed, as on a normal day: app0 ran an older image (some CVEs came, some went), a few
    # CVEs were not on KEV yet, one workload did not exist and another one has gone since.
    def image_cves(n, key, shift=0):
        rows = []
        for j in range(shift, shift + 150):
            i = n * 100 + j
            sev = "critical" if i % 10 == 0 else "high" if i % 10 < 4 else "medium"
            kev = i % 30 == 0 and not (baseline and i % 300 == 0)
            rows.append((f"CVE-2025-{i:05d}", key, sev, f"pkg{j % 40}", f"1.0.{j}", f"1.1.{j}" if j % 5 < 3 else "",
                         j % 12 == 0, (i % 100) / 400, kev))
        return rows
    IMAGES, CVES, WORKLOADS = {}, [], []
    for n in range(50):
        key = "o0" if baseline and n == 0 else f"i{n}"
        D[key] = "sha256:" + f"{n + (1000 if key == 'o0' else 0):064x}"
        IMAGES[key] = (f"app{n}", "1.9" if key == "o0" else "2.0")
        CVES += image_cves(n, key, 7 if key == "o0" else 0)
    for w in range(125):
        if w == (123 if baseline else 124):
            continue
        key = "o0" if baseline and w % 50 == 0 else f"i{w % 50}"
        WORKLOADS.append((f"ns{w % 25}", f"app{w}", "Deployment", "deployment", "main", f"app{w}-7f6d-abcde", key))
    EXPOSURE = [(f"ns{w % 25}", f"app{w}", "Deployment", "HTTPRoute", "gateway/public", f"app{w}.big.example", "public")
                for w in range(40)]
if baseline and cluster == "lab":  # lab a day ago: one case of every change reason on the Changes tab
    IMAGES = {"c": IMAGES["c"], "e": ("litellm", "1.76.0"), "f": ("redis", "7.2"), "9": ("worker", "1.0")}
    # alloy ran under a name with a 12-hex suffix, as a Crossplane provider's deployment is named after its revision
    # (seen 2026-11-19: a new revision with the same image, and every CVE read as a new and a gone workload). The
    # same workload: its changes below must still read as changes of alloy.
    WORKLOADS = [  # litellm on an older image; keycloak did not exist; cache/redis is gone today
        ("litellm", "litellm", "Deployment", "deployment", "litellm", "litellm-5c8b-p7k2d", "e"),
        ("monitoring", "alloy-fa2928245a44", "DaemonSet", "daemonset", "alloy", "alloy-k8x2p", "c"),
        ("cache", "redis", "Deployment", "deployment", "redis", "redis-7f6d-q9w3z", "f"),
        ("jobs", "worker", "Deployment", "deployment", "worker", "worker-5d4c-h2k8m", "9"),
    ]
    EXPOSURE = [("cache", "redis", "Deployment", "Service", "", "redis.apps.lab.example", "public")]
    CVES = [
        # Today on KEV and fixed in litellm's new image; yesterday neither.
        ("CVE-2026-1001", "e", "critical", "golang.org/x/net", "0.38.0", "", True, 0.93, False),
        # EPSS fell below 10% since (stops a HighEPSS alert).
        ("CVE-2026-1112", "e", "medium", "golang.org/x/net", "0.38.0", "", True, 0.15, False),
        # Loaded yesterday, not loaded today (still in the image).
        ("CVE-2026-1111", "e", "critical", "libxml2", "2.9.10", "2.9.14", True, 0.01, False),
        # Only in the old image: fixed by the bump.
        ("CVE-2026-0950", "e", "critical", "openssl", "3.0.13", "3.0.14", True, None, False),
        # The same CVE in a second package (as Debian/Ubuntu split libraries): one change, not two.
        ("CVE-2026-0950", "e", "critical", "libssl3", "3.0.13", "3.0.14", True, None, False),
        # alloy: same image; CVE-2026-3001 was not loaded yet, CVE-2026-3002's EPSS was below 10%.
        ("CVE-2026-3001", "c", "critical", "stdlib", "go1.24.4", "1.23.12,1.24.9", False, None, False),
        ("CVE-2026-3002", "c", "high", "stdlib", "go1.24.4", "1.24.6,1.25.1", True, 0.05, False),
        # Re-rated high to critical since, and taken off the KEV list.
        ("CVE-2026-3003", "c", "high", "busybox", "1.36.1", "", True, None, True),
        # worker ran a scanned image then; today it runs one without a scan yet: no "fixed" row may follow.
        ("CVE-2026-0800", "9", "critical", "expat", "2.6.0", "2.6.4", True, None, False),
        ("CVE-2026-0700", "f", "critical", "openssl", "3.0.11", "3.0.14", True, None, False),
    ]

out = []


def m(name, labels, value=1):
    out.append(name + "{" + ",".join(f'{k}="{v}"' for k, v in labels.items()) + "} " + str(value))


for k, (image, tag) in IMAGES.items():
    if k == "8":
        continue
    m("kubescape_image_info", {"image": image, "digest": D[k], "tag": tag})
for cve, k, sev, pkg, ver, fix, rel, epss, kev in CVES:
    image, tag = IMAGES[k]
    m("kubescape_image_vulnerability", {"image": image, "digest": D[k], "tag": tag, "cve": cve, "severity": sev,
                                        "package": pkg, "version": ver, "fixed_version": fix,
                                        "fix_state": "fixed" if fix else "not-fixed"})
    if rel:
        for ns, wl, kind, _, ctr, _, wk in WORKLOADS:
            if wk == k:
                m("kubescape_workload_vulnerability_relevant", {"namespace": ns, "workload": wl, "kind": kind,
                                                                "container": ctr, "digest": D[k], "cve": cve,
                                                                "package": pkg, "version": ver})
    if epss is not None:
        m("kubescape_cve_epss_score", {"cve": cve}, epss)
        m("kubescape_cve_epss_percentile", {"cve": cve}, min(1, epss + 0.05))
    if kev:
        # CVE-2026-1001: on both lists, and CISA knows ransomware campaigns use it ("KEV · ransomware"). Any other
        # one: only ENISA lists it, so its ransomware use is unknown.
        both = cve == "CVE-2026-1001"
        m("kubescape_cve_kev", {"cve": cve, "ransomware": "known" if both else "unknown",
                                "source": "cisa,enisa" if both else "enisa", "euvd": "EUVD-" + cve[4:]})
# A stale "loaded" series: litellm ran keycloak's image (d2) before; storage still has that scan. litellm now runs d1,
# d2 still runs in keycloak. It must not count as loaded in litellm.
if cluster == "lab" and not baseline:
    m("kubescape_workload_vulnerability_relevant", {"namespace": "litellm", "workload": "litellm", "kind": "Deployment",
                                                    "container": "litellm", "digest": D["b"], "cve": "CVE-2026-2102",
                                                    "package": "netty", "version": "4.1.100"})
# A Velero repository-maintenance Job (a new name every run) that loads alloy's critical CVE-2026-3001: Jobs do not
# alert (seen on lab 2026-11-19: every run read as a new and then a resolved workload) and the dashboard leaves them
# out, so nothing may change for it.
if cluster == "lab" and not baseline:
    m("kubescape_workload_vulnerability_relevant", {"namespace": "velero", "workload": "kopia-maintain-job-1795065750",
                                                    "kind": "Job", "container": "velero-repo-maintenance-container",
                                                    "digest": D["c"], "cve": "CVE-2026-3001", "package": "stdlib",
                                                    "version": "go1.24.4"})
if cluster == "lab" and not baseline:  # worker's new image has no scan yet (see the baseline)
    WORKLOADS = WORKLOADS + [("jobs", "worker", "Deployment", "deployment", "worker", "worker-7b9f-r4n6t", "8")]
    IMAGES = {**IMAGES, "8": ("worker", "1.1")}
for ns, wl, kind, wtype, ctr, pod, k in WORKLOADS:
    image, tag = IMAGES[k]
    m("kube_pod_container_info", {"namespace": ns, "pod": pod, "container": ctr, "image": f"docker.io/x/{image}:{tag}",
                                  "image_id": f"docker.io/x/{image}@{D[k]}", "uid": pod})
    m("namespace_workload_pod:kube_pod_owner:relabel", {"namespace": ns, "pod": pod, "workload": wl,
                                                        "workload_type": wtype})
    if wl == "keycloak":  # an init container with the same image: its CVEs are in the image, nothing is loaded
        m("kube_pod_init_container_info", {"namespace": ns, "pod": pod, "container": "keycloak-init",
                                           "image": f"docker.io/x/{image}:{tag}",
                                           "image_id": f"docker.io/x/{image}@{D[k]}", "uid": pod})
# kubescape_workload_finding, as the exporter's BuildFindings derives it: one series per loaded CVE of a running
# container of a Deployment, StatefulSet or DaemonSet (WORKLOADS is what runs, so the stale and the Job series above
# give none), with the highest severity of its packages and a fix when any of them has one.
RANK = {"medium": 1, "high": 2, "critical": 3}
for ns, wl, kind, _, ctr, _, k in WORKLOADS:
    found = {}
    for cve, ck, sev, _, _, fix, rel, epss, kev in CVES:
        if rel and ck == k:
            f = found.setdefault(cve, {"severity": sev, "fixable": False, "kev": kev,
                                       "exposed": any(e[:2] == (ns, wl) for e in EXPOSURE),
                                       "epss_high": epss is not None and epss >= 0.1})
            f["severity"] = max(f["severity"], sev, key=RANK.get)
            f["fixable"] = f["fixable"] or bool(fix)
    for cve, f in found.items():
        crit = f["severity"] == "critical"
        tiers = (f["kev"] and f["exposed"], crit and f["exposed"], f["kev"], f["epss_high"], crit and f["fixable"],
                 crit, True)
        m("kubescape_workload_finding", {"namespace": ns, "workload": wl, "kind": kind, "container": ctr,
                                         "digest": D[k], "cve": cve, "severity": f["severity"],
                                         **{x: str(f[x]).lower() for x in ("fixable", "kev", "exposed", "epss_high")},
                                         "priority": tiers.index(True) + 1})
# The dates per CVE and the SLA deadline, for an exporter with its cache volume: a publication date for every CVE
# (10 days ago) and a fix seen 5 days ago for every CVE with a fix. CVE-2026-3003 has no publication date yet (the
# exporter is still looking it up). tool, prod and stage: an exporter that knows no dates (the columns stay empty).
# lab and dev: only a term for high CVEs, of ten and a half days. CVE-2026-1001 was published 40 days ago and is
# critical: no term, no deadline. alloy's high CVE-2026-3002 was published 11 days ago, so its deadline passed 12
# hours ago, since yesterday: Changes says so next to its EPSS. The other high CVEs have 12 hours left. (keycloak
# and litellm's other high CVEs are new since yesterday, so they cannot show a deadline as the only change.)
# sla: tool's data with the terms 48h / 7d / 14d / 30d; keycloak's high CVE-2026-2102, published 40 days ago, is 26
# days past its 14 days.
if cluster in ("lab", "dev", "sla") and not baseline:
    TERM = {"critical": 7, "high": 14, "medium": 30} if cluster == "sla" else {"high": 10.5}
    AGE = {"CVE-2026-1001": 40, "CVE-2026-3002": 11, **({"CVE-2026-2102": 40} if cluster == "sla" else {})}
    published = {}
    for cve, _, _, _, _, fix, _, _, _ in CVES:
        if cve == "CVE-2026-3003":
            continue
        published[cve] = now - AGE.get(cve, 10) * 86400
        m("kubescape_cve_published_timestamp_seconds", {"cve": cve}, published[cve])
        if fix:
            m("kubescape_cve_fix_seen_timestamp_seconds", {"cve": cve}, now - 5 * 86400)
    for ns, wl, kind, _, ctr, _, k in WORKLOADS:
        for cve, ck, sev, _, _, _, rel, _, _ in CVES:
            if rel and ck == k and cve in published and sev in TERM:
                labels = {"namespace": ns, "workload": wl, "kind": kind, "container": ctr, "digest": D[k], "cve": cve,
                          "sla": sev if sev in ("critical", "high") else "other"}
                m("kubescape_workload_finding_due_timestamp_seconds", labels, int(published[cve] + TERM[sev] * 86400))
                # The moment the term counts from: publication in this data (--sla-from=published).
                m("kubescape_workload_finding_sla_start_timestamp_seconds", labels, published[cve])
for e in EXPOSURE:
    m("kubescape_workload_exposure_info", dict(zip(("namespace", "workload", "kind", "via", "gateway", "hostname",
                                                    "access"), e)))
m("kubescape_cve_exporter_last_success_timestamp_seconds", {}, now - (7200 if cluster == "prod" else 60))
# dev: the EPSS feed failed for 4 days ("exploit data is old"), on stage the EUVD feed (the same); tool: only a posture
# feed did (no such text).
for feed in ("epss", "kev", "euvd", "cve", "frameworks"):
    stale = (cluster, feed) in (("dev", "epss"), ("stage", "euvd"), ("tool", "frameworks"))
    m("kubescape_cve_exporter_feed_last_success_timestamp_seconds", {"feed": feed}, now - (4 * 86400 if stale else 3600))
m("kubescape_cve_exporter_feed_data_timestamp_seconds", {"feed": "epss"}, now - 86400)
m("kubescape_cve_exporter_feed_data_timestamp_seconds", {"feed": "kev"}, now - 172800)
m("kube_cronjob_status_last_successful_time", {"namespace": "kubescape", "cronjob": "kubevuln-scheduler"},
  now - 3600)
m("kubescape_vulnerabilities_total_workload_critical", {"namespace": "x", "name": "y"}, 0)
# stage: tool's data, and two vulnerability alerts of keycloak that are pending (for: 1h has not passed), none firing.
# The test rules fire at once (rules.sh drops for), so pending only exists as scraped ALERTS series.
if cluster == "stage" and not baseline:
    for alertname, severity in (("VulnerabilityRelevantCriticalPublic", "critical"),
                                ("VulnerabilityRelevantHighEPSS", "warning")):
        m("ALERTS", {"alertname": alertname, "alertstate": "pending", "namespace": "keycloak", "workload": "keycloak",
                     "container": "keycloak", "severity": severity})
if baseline:  # the vulnerability alert redis had a day ago
    m("ALERTS", {"alertname": "VulnerabilityRelevantCriticalFixable", "alertstate": "firing", "namespace": "cache",
                 "workload": "redis", "container": "redis", "severity": "warning"})
    # alloy's alert was pending a day ago (its condition held, for: 1h had not passed yet): not new today (seen on
    # lab 2026-11-18: velero/node-agent read "+1 new" while nothing had changed).
    m("ALERTS", {"alertname": "VulnerabilityRelevantHighEPSS", "alertstate": "pending", "namespace": "monitoring",
                 "workload": "alloy", "container": "alloy", "severity": "warning"})
# "exporter": only kubescape-findings-exporter's series, for the second lab scrape (an exporter restart duplicates
# those, not kube-state-metrics or recording rules).
if len(sys.argv) > 2 and sys.argv[2] == "exporter":
    out = [line for line in out if line.startswith("kubescape_")]
# old: tool's data, and a day ago an exporter from before kubescape_workload_finding: the Changes tab compares that
# series, so it has nothing to compare with ("No data from ..."), and must not read every finding as new.
if baseline and cluster == "old":
    out = [line for line in out if not line.startswith("kubescape_workload_finding")]
if baseline and cluster == "prod":  # prod a day ago: the exporter, but no kube-state-metrics (a partial baseline)
    out = [line for line in out if line.startswith("kubescape_cve_exporter_last_success")]
out = list(dict.fromkeys(out))  # big: a CVE that several images share got its score and KEV listing once per image
if baseline:
    # OpenMetrics for promtool: the scrape labels added, families not interleaved, a sample every minute. big: every
    # four minutes (an instant query looks back five) and a shorter window, or its baseline is half a gigabyte; it
    # holds for an hour after the backfill.
    rows = []
    span = range(now - 25 * 3600 - 900, now - 23 * 3600, 240) if cluster == "big" else \
        range(now - 26 * 3600, now - 22 * 3600, 60)
    for line in sorted(out):
        name, rest = line.split("{", 1)
        labels, value = rest.rsplit("} ", 1)
        labels = f'cluster="{cluster}",job="{cluster}",instance="vuln-www:8000"' + ("," + labels if labels else "")
        # The exporter's last success follows the sample time, so "updated N min ago" reads right at that moment.
        rows += [f"{name}{{{labels}}} {t - 60 if name.endswith('_last_success_timestamp_seconds') else value} {t}"
                 for t in span]
    out = rows + ["# EOF"]
print("\n".join(out))
