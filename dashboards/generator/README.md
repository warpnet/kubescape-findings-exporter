# Dashboard generator

The two dashboards in [`dashboards/`](..) are **generated** by the Python scripts in this directory (Python 3,
standard library only). The JSON is what Grafana imports; the generator is what people and agents change.

```bash
dashboards/generator/generate.sh   # regenerate both dashboards and run the static checks
git diff --stat                    # only the dashboard you meant to change may differ
```

- **Never edit a generated JSON file by hand**: change its generator and run `generate.sh`. The next run would
  overwrite a hand edit, and CI fails when the committed JSON is not what the generator writes.
- **Never save a generated dashboard from Grafana**: port the change into the generator instead.
- **The dashboards are always compatible with the exporter.** A change to a series, a label or a recording rule
  changes the generator and the regenerated JSON in the same pull request. `go test ./...` fails when a dashboard
  queries a series or recording rule that does not exist (names only, not labels).

## How the dashboards are built

| Path | Purpose |
|---|---|
| `../kubescape-vulnerabilities.json`, `../kubescape-posture.json` | The generated dashboards, named `<uid>.json`. |
| `lib.py` | The shared building blocks: the colour tokens and components of [DESIGN.md](DESIGN.md) (`chip`, `banner`, `html`, ...) and the v2 plumbing (`grid`, `element`, `var`, `sql`, `target`). |
| `vulnerabilities.py`, `posture.py` | One generator per dashboard. |
| `check.py` | Static checks of every JSON file: the machine-checkable rules of this file and DESIGN.md. |
| `generate.sh` | Regenerates every JSON file and runs the checks. |
| `tests/vulnerabilities/` | The Vulnerabilities dashboard's query tests: synthetic data, a local stack, expected panel output. |

Every panel fetches flat fact tables with hidden instant Prometheus queries and joins them in one Grafana SQL
expression, which also writes the HTML (chips, severity bars, the verdict banner). Something both dashboards need
goes into `lib.py`, and changing a `lib.py` helper must leave the other dashboard's JSON unchanged (`git diff` after
`generate.sh`) unless that is the point of the change. Some code still keeps its own variant of a helper
(Vulnerabilities' SQL-literal `chip`, Posture's `banner`) or calls `html(..., grow=False)`: it predates `lib.py`.
Use the `lib` version in anything new.

## Conventions

- `metadata.name` is the uid and the URL (`/d/<uid>/...`), fixed and readable; the file is `<uid>.json`.
- Variables: `cluster` first, from the dashboard's own metric so only clusters with data are offered, single value
  without a default. Every query variable is an instant query (`query_result(count by (<label>) (<series>))`), not
  `label_values()`: with the time range "now to now" Grafana asks `label_values()` for the last minute only, which
  is empty after a missed scrape or a restart of the exporter. Then `namespace`, `workload` and the rest
  (multi-value, All = `.*`).
  Prefer column filters to hidden variables: a hidden variable stays in the URL, follows the user to other tabs and
  narrows a table nobody sees narrowed. `check.py` fails on a hidden variable, unless it is kept out of the URL
  (`skipUrlSync`): such a one narrows nothing and only shows or hides a tab.
- Datasource: `prometheus`. Every query on exporter series filters on `cluster="$cluster"`; a panel over all
  clusters says so with `cluster=~".+"`.
- Keep queries cheap. Instant queries everywhere except trend panels; long ranges and large joins come from the
  recording rules in `chart/files/rules.yaml`.
- Never use `group_left` on exporter series: during an exporter restart two pods serve the same series and the join
  fails. Reduce with `max by (<the series' own labels>)` first and join with `and on (...)`. The owner join on
  kube-state-metrics series is the only allowed `group_left`.
- The dashboard must never disagree with the alerts: a verdict or status reads `ALERTS` (the same rules), not its
  own thresholds.

## Grafana 13.3 SQL expressions: known limits

These cost real debugging time; check every new expression against them.

- An expression refuses more than **100,000 input cells** (rows × columns of every query it reads, Time and Value
  included; `[expressions] sql_expression_cell_limit` raises it) and as many output cells. The data grows with the
  clusters, so fetch only the columns a panel uses (`max by (...)`, `with_views(cols=...)` in `vulnerabilities.py`),
  filter rows in PromQL, and precompute joins of large tables as recording rules. Measure a changed panel against
  the data of a large cluster before merging.
- An expression may be at most **10000 characters** after variable interpolation. Keep the source under 9500, and
  use `${__url.params}` at most **once** per expression: it expands to the whole URL in the browser.
- `GREATEST` and `CONCAT_WS` are blocked. Use `-LEAST(-a, -b)` and a concatenation with a leading separator that is
  cut off with `SUBSTRING`. `LEAST`, `SUBSTRING_INDEX`, `LOCATE`, `DATE_FORMAT`, `FROM_UNIXTIME`, `UNIX_TIMESTAMP`
  work. Dates come out in UTC: say "UTC" next to them.
- SQL names are case-insensitive: a CTE must not share its name with a query refId (`cwb` clashes with `CWB`).
- Grafana detects tables by name: a top-level `UNION` and a CTE without `FROM` (`u AS (SELECT 'x')`) make it look
  for a query refId and fail with "table not found". Wrap the union in a CTE; put constants in a CTE that has a
  `FROM`.
- An SQL expression can only read datasource queries, not another SQL expression.
- Give every hidden fact query a dummy row (`or label_replace(vector(-1), ...)`) so its table and columns exist when
  the series are empty, and filter `__value__ >= 0` in SQL.
- PromQL `offset` only works on a selector: `max_over_time(<selector>[15m] offset 1d)`.
- The HTML sanitizer drops `white-space` and `line-height` and strips inline `<svg>` (use
  `<img src="data:image/svg+xml,…">`). Use `&nbsp;` inside a chip so it never wraps.
- `${__url.params}` already starts with `?`; append with `&`.
- Conditional rendering (show/hide by variable) works on rows, not on grid items.

## Validating a change

```bash
dashboards/generator/generate.sh
go test ./...
```

`check.py` fails on: a JSON file that is not v2 or not named `<uid>.json`, a hidden time picker, a hidden variable,
an SQL expression of 9500 characters or more, `${__url.params}` more than once in one expression, `GREATEST` or
`CONCAT_WS`, HTML without a markdown column, an HTML column with a column filter, `group_left` on exporter series,
an unexpanded Python placeholder or unbalanced brackets in PromQL, duplicate table titles in a tab, and a tab after
the first that does not start with an explanation text panel.

`go test` (`TestDashboardsQueryKnownSeries`) fails when a dashboard queries a `kubescape_*` series the exporter does
not describe or a `kubescape:*` recording rule that is not in `chart/files/rules.yaml`.

Neither runs a query; the query tests below do, for the Vulnerabilities dashboard. Posture has none yet: look at a
changed panel in a Grafana 13.3 with real data, and say plainly what you could and could not check.

### Vulnerabilities: query tests

```bash
dashboards/generator/tests/vulnerabilities/run.sh --down   # about a minute; --down stops the stack afterwards
```

`run.sh` regenerates the dashboard, starts a local Prometheus (`:3988`) and Grafana 13.3 (`:3989`) in Docker, serves
synthetic metrics for nine clusters (`env/gen_metrics.py`: lab, dev, tool, prod, stage, sla, old, rst and big, with a
second scrape of lab as an exporter restart; rst is lab with a restricted, a mixed and an unknown way in, for the
`...Public` and `...Restricted` alerts), backfills lab's state a day ago (`env/backfill.sh`), loads the chart's own
rules (`chart/files/rules.yaml`, rendered with `helm template`), runs every panel's queries through Grafana as the
browser would, and compares them with `checks/expect.py`. Then `checks/static.sh` checks the dashboard's own structure
(tabs, variables, queries). It needs Docker, Python 3, `helm`, `jq`, `yq` and `curl`. It is not part of CI: it needs
Docker, two images and about a minute.

- **A change to a panel starts with its expectation** in `checks/expect.py`: write the rows you expect, see them
  fail, then change the generator. The scenario in `env/gen_metrics.py` has one case of each thing the dashboard
  distinguishes (KEV, EPSS, exposure, init containers, a stale scan, every Changes reason); add a case there when
  you add a distinction.
- **A change to a series, a label or a rule the dashboard reads** changes `env/gen_metrics.py` with it: the synthetic
  data must be what the exporter would serve.
- `env/chrome.sh dom|shot URL` renders a page in headless Chrome (`CHROME` overrides the path) for a screenshot or
  the final HTML, where links and `${...}` variables are filled in. `env/import.sh <file>` loads a dashboard into
  the local Grafana.
- **A change that should make a panel faster is measured**: with the stack running (`run.sh` without `--down`),
  `python3 -I dashboards/generator/tests/vulnerabilities/checks/run_queries.py --time` runs every panel three times
  for the cluster `big` and prints the median time and the rows per panel, slowest first. `big` is generated at the
  size of a real cluster (50 images, 7,500 image CVE rows, 1,600 loaded ones, with a slightly different state a day
  ago) and has no expectations. Its baseline holds for an hour after the stack starts. Grafana runs the queries of
  a panel one after another, so a panel takes the sum of its queries: count how often a query reads
  `kubescape_image_vulnerability`, and how often over a window.

## What each dashboard shows

### Vulnerabilities

Critical, high and medium CVEs in the images running on the cluster, from the Kubescape operator through the exporter. A
Grafana v2 dashboard (Grafana 13) with tabs, modelled on Kubescape's Headlamp plugin. One cluster at a time; namespace,
workload, image and CVE narrow every tab down, and clicking a workload, image or CVE sets that variable. **Loaded**
(relevant, in Kubescape's words) means the vulnerable package is loaded at runtime; **Show** switches the CVE lists of
Workloads, CVEs and Images between loaded and all CVEs of the image (its URL value stays `relevant`). Show all needs a
selection (a namespace, workload, image or CVE): without one the CVE lists stay empty and the tiles say so. The
Changes tab does not follow Show: it compares loaded CVEs. **Severity** (critical, high, medium; multi-select)
narrows every CVE panel; the verdict
and the to-do list follow the alerts and ignore it, the image and the CVE filter. The **Posture** link at the top opens
the Posture dashboard for the same cluster and namespaces, with its own time range. **Time picker**: every tab shows
the state at the end of the time range (instant queries) and nothing reads the range itself, so the default is "now to
now". Pick an end in the past to see the dashboard as it was then, as far back as Prometheus keeps data (30 days at
most). The verdict then starts with "as of <time> UTC", so a screenshot of an old state is not
taken for the current one. Links between tabs keep the range. The trend panels on Trends and data always show the last
30 days up to now. Names (CVE, workload, namespace, image) are plain text with a Grafana data link, so the column filter
and sorting work on them; columns with chips or bars have no column filter. Severity colours follow Kubescape's Headlamp
plugin: critical purple, high red, medium orange. A single severity is a coloured label (Grafana's pill cell, so its
column filter works); counts per severity are one segmented bar, solid for loaded CVEs and tinted for all. Red, amber
and green elsewhere are status (verdict, KEV, EPSS), and exposure is blue. The numbers of each donut stand in a small
panel next to it, in severity (or access) order: Grafana's own pie legend sorts by value. In counts and reasons KEV
means known exploited: on CISA's KEV catalog or on ENISA's EUVD exploited list, which the exporter merges. The chip of
one CVE names the list that has it: **KEV** (CISA), **EUVD** (ENISA) or **KEV · EUVD**, with **· ransomware** when
CISA knows ransomware campaigns use the CVE. "Exploit data is old" in the verdict means the EPSS, KEV or EUVD feed is
stale.

- **Overview** (the landing tab, the daily check): the verdict follows the vulnerability alerts exactly (it reads
  `ALERTS`): red when a critical alert fires (by default a loaded KEV CVE or a loaded critical in a workload that can be
  reached from outside the cluster; the sub-line says "publicly exposed" or "behind a restricted entry", after the
  `...Public` and `...Restricted` alerts), amber for a warning (a loaded KEV CVE that is not exposed, a loaded critical
  with a fix, a loaded CVE with an EPSS of 10% or more), grey "Pending: N workloads" when no alert fires yet but at
  least one is pending (its condition holds; every vulnerability alert has `for: 1h`, so this is the first hour after a
  new finding or a fresh install; the sub-line names the pending categories without links), green only when nothing
  fires or is pending, and grey ("Data not current") when the exporter or the daily scan fails. Its right column also
  says how many workloads got an alert (new) or lost all their alerts (resolved) since yesterday, once the exporter has
  a day of data. Every count per alert kind is a link to the Workloads tab with exactly those workloads selected; the
  since yesterday counts open the Changes tab with those workloads selected (Show and the other variables as set). That
  counts workloads, not CVEs: an alert also starts when a CVE gets on the KEV list or above 10% EPSS, becomes loaded or
  the workload becomes exposed. Next to it "Exposure status": exposed or not, from the same alerts, in the colour of
  the heaviest one that fires (red critical, amber warning; grey "Exposure pending" while one is only pending), and
  "All clusters": the verdict of every cluster that runs the exporter,
  whatever Cluster is set to (a grey "pending: N" chip when its alerts are only pending; click one to switch to it).
  Green means checked and nothing to do, never "nothing has fired yet". Then the funnel in columns (unique critical and
  high CVEs: in the running images, loaded, exploitable = KEV or EPSS ≥ 10%, exploitable and exposed; the last three
  read the exporter's `kubescape_workload_finding`, as the alerts do; each step part of the one before; the bar shows
  its share of the first, purple critical and red high; the last step is a different set from the Exposure status card,
  which counts workloads with any loaded critical or KEV CVE behind an entry point), the top namespaces, the most
  widespread CVEs, "Changed since yesterday" (the alert-relevant rows of the Changes tab, always compared with
  yesterday, so it matches the verdict's line), the to-do list (one row per workload container with a firing alert, with
  KEV / EPSS / exposure / fix chips, the worst CVE and a link to all CVEs of the workload; sorted by the exporter's
  `priority` of its most urgent loaded CVE: exploited and exposed, critical and exposed, exploited, EPSS ≥ 10%, a
  critical with a fix, a critical without) and the ten upgrades that clear the most loaded CVEs, each with the lowest
  version that fixes all CVEs of that package. The alerts link here with their workload selected. **fixable critical**
  means a fixed package version exists, not that the image has a release with it; **critical without fix** that none
  exists yet.
- **Changes**: what changed in the loaded CVEs since **Compare with** (yesterday, last week or 4 weeks ago; 28 days
  keeps the comparison inside Prometheus' 30 days) up to the end of the time range. It compares the loaded
  CVEs whatever **Show** is set to: Prometheus works out which findings (`kubescape_workload_finding`) differ between
  the two moments, and only the CVEs of those are fetched from the images. What changed in CVEs that nothing loads is on
  the CVEs tab (Show all, marked new). The comparison needs that series at the comparison moment: after an upgrade from
  an exporter without it, the tab says "No data from ..." until the series is that old. Becoming
  loaded or no longer loaded in the same image only changes the **load status** (Change **now loaded** or **no longer
  loaded**): counted apart from new and resolved (a grey "load status changed" tile) and listed after the other changes,
  because a restarted pod loads much more at start (seen 2026-11-19: new requests made 54 CVEs read as new without a new
  image). One row per workload container and CVE that changed (a CVE in several packages is one row, "+N more"). Each
  column says one thing: **Change** the kind of change, **Reason** why or what else changed: **new image** (the CVE came
  with another image), **new workload**, **newly found** (same image, a CVE the scanner did not know before); **on KEV**
  / **off KEV**, **EPSS ≥ 10%** / **EPSS < 10%**, **now critical** / **no longer critical** (a re-rating) and **fix
  available** for a CVE that was already loaded; **fixed** (no longer in the image), **workload gone**. A load status
  row has no reason of its own (the Change column says it; seen 2026-11-19: "now loaded" read three times on one row).
  Exposure changes are rows per workload (**now exposed**, **no longer exposed**) listing the loaded critical and KEV
  CVEs they put within reach. A workload is matched without a trailing 12-hex revision hash: a Crossplane provider's
  deployment is named after its revision, and a new revision with the same image read as a new and a gone workload (seen
  2026-11-19). Rows that can start or stop a vulnerability alert carry an **alert** marker and come first. A rollout to
  an image that still loads the same package is no change (digest, package and version are not part of the key); while
  the new image has no relevancy data yet (not scanned, or the node-agent has not seen it load anything) its container's
  CVEs from before are left out rather than shown as fixed; a renamed workload (a Crossplane provider revision) reads as
  gone plus new. The tiles count new, resolved, newly exploitable and fix available; the table narrows with its column
  filters, among them **Change** (new, changed, resolved, exposure). Without exporter and kube-state-metrics data at the
  comparison moment, or without current exporter data, the tab says "No data from <time>" instead of listing everything
  as new or fixed. Severity keeps CVEs with that severity now or at the comparison moment. The Package column shows the
  fixed version in the installed release line.
- **Workloads**: at the top the loaded CVEs of the selected workloads per severity (donut, with loaded of all next to
  it) and how they are reached; with all workloads selected that is the whole cluster. Below, every workload container
  riskiest first (by the same `priority` as the to-do list, then loaded criticals, exposure and loaded highs), with
  loaded and all CVEs side by side as severity bars, the number of KEV CVEs, the highest EPSS (orange from 10%) and
  how many CVEs have a fix. Those three follow Show, as the CVE list at the bottom: of the loaded CVEs, or of all in
  the image. An `init` chip marks an init container: it runs briefly at
  start, so nothing of its image is loaded. At the bottom the CVEs of the selection, each with the smallest fixed
  version above the installed one; the image links to the Images tab, where you see how to fix it.
- **CVEs**: at the top the CVEs of the selection per severity (donut) and how many are on KEV, have an EPSS of 10% or
  more, have a fix and are in an exposed workload (any severity, exploitable or not). Below, one row per CVE, KEV first,
  then EPSS, then severity (a Severity label before the ID), with KEV, EPSS, the fix per package (installed version →
  smallest fixed version above it, or "no fix"; two packages, then +N more), the number of workloads that load it, the
  most open exposure and a link to the advisory (NVD, GitHub, Go, osv.dev for the rest). Published is the day the CVE
  was published (`kubescape_cve_published_timestamp_seconds`), as day-month-year: a date says more than a number of
  days. It is empty while the exporter has not looked it up. The CVE lists on Workloads and
  Images show the fix the same way. At the bottom, where the selected CVE is loaded (one row per CVE and container when
  every CVE is selected), in the same columns as the Workloads table; the image links to the Images tab.
- **Images**: one row per running image with loaded and all CVEs as severity bars and how many CVEs have a fix
  (following Show: of the loaded CVEs, or of all); below, for the selected image, the
  package upgrades that fix its CVEs (each with the lowest version that fixes all CVEs of that package) and every
  finding (following Show; with Show all a `loaded` chip marks the loaded ones). Last, the running containers whose
  image Kubescape has not scanned at all: nothing else on the dashboard counts them.
- **Upgrades**: at the top the CVEs of the selection with a fix per severity (donut) and the fix coverage: how many have
  a fix, how many KEV CVEs have one, how many package bumps (in how many images) that takes, and how many criticals have
  no fix. Below, one row per bump (following Show): the fix block (installed → lowest version that fixes all CVEs of
  that package), the CVEs it clears as severity bars (loaded and all), KEV, EPSS (the highest of those CVEs; both
  following Show like the rows, so with Show all a bump that only clears a CVE nothing loads still says it is
  exploited), exposure and workloads, KEV first, then loaded criticals. Then "By package": the same bumps per package
  over all images (Go stdlib, golang.org/x/net), with the number of images and workloads and the highest of the
  per-image fixed versions, so one dependency or base image bump that fixes many images stands out. Last, the critical
  and high CVEs without a fix (mitigate instead), with their context, exposure and first workload. The Images tab shows
  the same upgrades table for the selected image.
- **Exposure**: at the top the exposed workloads by access (donut; **public**: the load balancer has no source IP
  filter; **restricted**: it has one, the internal gateways; **unknown**: a NodePort, or no load balancer found) and the
  risk behind the entry points: how many workloads are exposed, and how many of those load a KEV CVE, a critical or a
  CVE with an EPSS of 10% or more (the first two fire the critical alerts). Below, one row per exposed workload like the
  Workloads table (access, entry points, loaded CVEs as severity bars, KEV, EPSS, Fixable), KEV first, then loaded
  criticals, then the most open access; last, every entry point (route, Ingress or LoadBalancer/NodePort Service), with
  the hostname linking to the site.
- **SLA**: only on a cluster whose exporter has SLA terms (a hidden variable, `has_sla`, is the cluster's name when the
  exporter serves `kubescape_workload_finding_due_timestamp_seconds`, and Grafana shows the tab by it): without terms
  the columns would take room from everyone who does not use them. Three numbers (overdue in red, due within 7 days in
  orange, on track in green) and one row per loaded CVE of a running workload container with a deadline, the most
  overdue first: the status, the time over or left, the deadline, the moment its term counts from
  (`kubescape_workload_finding_sla_start_timestamp_seconds`; which moment follows the exporter's `--sla-from`), the term
  that set it, the day the CVE was published and the day the exporter first saw a fix
  (`kubescape_cve_fix_seen_timestamp_seconds`, only with its cache volume). It follows the filters at the top. The
  verdict and "To do today" on the Overview tab count `VulnerabilityRelevantOverdue` like the other vulnerability
  alerts, the latter with an "overdue" chip that says by how much. On the Changes tab a CVE whose deadline passed since
  the comparison moment has the reason "past SLA deadline", also when nothing else about it changed.
- **Trends and data**: the age of the data (EPSS and KEV data, the exporter's last list, the daily scan, the feed
  downloads) as coloured numbers, red once the matching health alert fires, with the threshold under each, and the
  number of running images without any scan (red above 0, listed on the Images tab). Below, the loaded CVEs per day as
  stacked severity bars, and next to it all CVEs in the running images and the new (orange) and resolved (green) loaded
  CVEs per day, side by side, counted only on days with data the day before. These panels always show the last 30 days
  up to now, whatever the time picker says, and follow the Severity filter. A month per day reads every series that
  existed in that month, and the exporter's series get a new one with each rollout and each exporter restart: the
  loaded CVEs are read from the recording rule and new and resolved from `kubescape_workload_finding`, which has the
  severity as a label (no bars from before the exporter served it). Joined from the relevant and the image series
  the three panels timed out after 30 seconds on a cluster with 13,000 image CVE series (2027-01-01).

How it is built: every panel fetches flat tables with hidden instant Prometheus queries and joins them in a Grafana SQL
expression, which also writes the chips and bars as HTML (markdown cells). Grafana's HTML sanitizer drops `white-space`,
`flex` and `line-height`; chips use non-breaking spaces instead. Numbers count unique CVEs, not one per container. Which
workload runs which image comes from kube-state-metrics (`image_id`). The dashboard covers Deployments, StatefulSets and
DaemonSets, and so do the vulnerability alerts. Jobs and CronJobs are left out: short-lived pods mostly have no relevant
data, and a Job that runs long enough (Velero's kopia maintenance Jobs) gets a new name every run, so it would read as a
new and then a resolved workload each time; its image alerts through the image's long-running workloads. During a
rollout a container runs two images: both count. For containers that were already running when Kubescape started,
relevant is a lower bound until the workload restarts. Low and negligible CVEs are not exported per CVE.

Size: a Grafana SQL expression refuses more than `sql_expression_cell_limit` input cells (rows × columns, the Grafana
default 100,000). Joining the loaded CVEs with every image CVE in SQL broke every tab on a larger cluster (about 140,000
cells per panel, 2026-11-20). So the loaded CVEs come already joined with their severity, fix and image from the
recording rule `kubescape:workload_vulnerability_relevant:joined` (`chart/files/rules.yaml`), each panel fetches only
the columns it uses (`with_views(cols=...)`), the "all" counts use a reduced fact (`PVA`: digest, CVE, severity, fix)
and the upgrade tables only the CVEs with a fix (`PVF`). Every image CVE (`PV`) is only fetched with Show all and a
selection. The largest panel on that cluster was ~77,000 cells afterwards. The Changes tab compared every CVE of the
running images at both moments (168,000 cells and six seconds on a cluster with 11,000 image CVEs, 2027-01-02); it now
fetches the findings of both moments and the image rows of the CVEs whose finding changed.

### Posture

Kubescape configuration scans (posture and compliance), modelled on Kubescape's own Headlamp plugin, from the Kubescape
operator through the exporter and the posture recording rules in `chart/files/rules.yaml`. A Grafana v2 dashboard
(Grafana 13) with tabs; the tables join their Prometheus queries with SQL expressions and show severity and Pod Security
levels as coloured chips. Styled like the Vulnerabilities dashboard: the same severity colours (critical purple, high
red, medium orange, low grey), numbers in their colour on plain tiles (grey at zero), compliance as solid bars (red
below 60%, amber below 80%, green) with the percentage next to them, a short explanation at the top of every tab.
Variables: cluster and namespace. The **Vulnerabilities** link at the top opens the Vulnerabilities dashboard for the
same cluster and namespaces.

- **Score**, as Kubescape (Headlamp) computes it: per control passed / all resources it was evaluated on (skipped ones
  count as not passed), averaged over every control of the framework; a control without any resource on the cluster
  counts as 100%. On a managed Kubernetes service the provider runs the control plane, so the CIS sections 1-3 have no
  resources and score 100%. A namespace's **compliance** is its passed checks / all its checks (a check is one resource
  against one control).
- Tab **All**: a status card like the Vulnerabilities verdict, from the posture alerts: amber while `PostureRegression`
  fires (resources newly fail a critical or high control since yesterday; the namespaces are listed), grey when
  `KubescapePostureScanStale` or `KubescapeCveExporterFailing` fires, green otherwise, with the age of the newest scan;
  next to it the CIS, NSA and Security score. "New since yesterday": every resource that newly fails a critical or high
  control, with its control and severity, from the recording rule `kubescape:posture_resource_failed:new` that the alert
  counts, so table and alert always agree (generated name suffixes and node names are ignored in the comparison; a row
  disappears after about a day; not narrowed by the namespace selection). "Namespaces" with the compliance per framework
  side by side and the PSS `enforce` and `warn` labels; "Frameworks per cluster" with every framework on every cluster;
  "Path to restricted" (resources in `baseline` namespaces that still fail a control the `restricted` Pod Security
  Standard requires: C-0013 non-root, C-0016 privilege escalation, C-0046 capabilities, C-0055 hardening, C-0210
  seccomp); score trend.
- Tabs **CIS** (`cis-v1.12.0`), **NSA** and **Security**, one framework each:
   - Overview: score, checks, configuration issues (failed checks), failed controls; for CIS the score per section,
     where "4. Worker Nodes" is the node score.
   - "Controls": every control evaluated in the selected namespaces with severity, compliance, failed, passed and
     skipped resources; failing controls first. Click an ID for the ARMO hub page.
   - "Resources": one row per failing resource with the PSS `enforce` level of its namespace, its worst severity and the
     IDs of its failed controls, most severe first. A finding in a `privileged` namespace is usually deliberate, one in
     a `baseline` namespace is something to fix or record as an exception.
   - "Namespaces": compliance, PSS `enforce` and `warn`, checks and issues. Click a namespace to narrow the dashboard to
     it.
   - "Cluster-wide": compliance and failing resources without a namespace (nodes, cluster roles, cluster role bindings),
     not affected by the namespace selection.
   - Score trend.

The PSS columns come from kube-state-metrics (`kube_namespace_labels`). The `PostureRegression` alert links here with
its cluster and namespace selected.
