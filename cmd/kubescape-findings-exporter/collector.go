package main

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	imageInfoDesc = prometheus.NewDesc("kubescape_image_info",
		"Image (digest) with a Kubescape scan result.",
		[]string{"image", "digest", "tag"}, nil)
	imageVulnDesc = prometheus.NewDesc("kubescape_image_vulnerability",
		"CVE in one package version of an image, from the Kubescape scan.",
		[]string{"image", "digest", "tag", "cve", "severity", "package", "version", "fixed_version", "fix_state"}, nil)
	relevantDesc = prometheus.NewDesc("kubescape_workload_vulnerability_relevant",
		"CVE whose package a workload container loads at runtime.",
		[]string{"namespace", "workload", "kind", "container", "digest", "cve", "package", "version"}, nil)
	findingDesc = prometheus.NewDesc("kubescape_workload_finding",
		"Loaded CVE in a running container of a Deployment, StatefulSet or DaemonSet, with what decides its urgency.",
		[]string{"namespace", "workload", "kind", "container", "digest", "cve", "severity", "fixable", "kev", "exposed",
			"epss_high", "priority"}, nil)
	exposureDesc = prometheus.NewDesc("kubescape_workload_exposure_info",
		"Workload reachable from outside the cluster, with its entry point.",
		[]string{"namespace", "workload", "kind", "via", "gateway", "hostname", "access"}, nil)
	lastSuccessDesc = prometheus.NewDesc("kubescape_cve_exporter_last_success_timestamp_seconds",
		"Unix time of the last complete list of Kubescape vulnerability manifests.", nil, nil)
	epssScoreDesc = prometheus.NewDesc("kubescape_cve_epss_score",
		"EPSS: probability that the CVE is exploited in the next 30 days (FIRST).", []string{"cve"}, nil)
	epssPercentileDesc = prometheus.NewDesc("kubescape_cve_epss_percentile",
		"EPSS percentile: share of all CVEs with a lower or equal score.", []string{"cve"}, nil)
	kevDesc = prometheus.NewDesc("kubescape_cve_kev",
		"CVE known to be exploited in the wild: on CISA's KEV catalog or ENISA's EUVD exploited list.",
		[]string{"cve", "ransomware", "source", "euvd"}, nil)
	postureResourcesDesc = prometheus.NewDesc("kubescape_posture_control_resources",
		"Resources with one status for one Kubescape control, per namespace.",
		[]string{"namespace", "control", "status"}, nil)
	postureFailedDesc = prometheus.NewDesc("kubescape_posture_resource_failed",
		"Resource failing a Kubescape control; binding is set for RBAC subjects.",
		[]string{"namespace", "kind", "name", "binding", "control"}, nil)
	postureInfoDesc = prometheus.NewDesc("kubescape_posture_control_info",
		"Kubescape control on the cluster, with its name and severity.", []string{"control", "name", "severity"}, nil)
	postureFrameworkDesc = prometheus.NewDesc("kubescape_posture_framework_control",
		"Framework a Kubescape control belongs to: every control of regolibrary's frameworks; unmapped for a control "+
			"on the cluster that the feed does not know.",
		[]string{"framework", "control"}, nil)
	postureSectionDesc = prometheus.NewDesc("kubescape_posture_framework_section",
		"CIS section a Kubescape control belongs to, from regolibrary's frameworks.",
		[]string{"framework", "section", "section_name", "control"}, nil)
	postureLastScanDesc = prometheus.NewDesc("kubescape_posture_last_scan_timestamp_seconds",
		"Unix time of the newest Kubescape configuration scan report.", nil, nil)
	publishedDesc = prometheus.NewDesc("kubescape_cve_published_timestamp_seconds",
		"Unix time the CVE was published, from its CVE Record.", []string{"cve"}, nil)
	fixSeenDesc = prometheus.NewDesc("kubescape_cve_fix_seen_timestamp_seconds",
		"Unix time this exporter first saw a fix for the CVE; not the day the fix was released.", []string{"cve"}, nil)
	dueDesc = prometheus.NewDesc("kubescape_workload_finding_due_timestamp_seconds",
		"Unix time a finding should be gone by, the earliest SLA term that applies; sla names the term.",
		[]string{"namespace", "workload", "kind", "container", "digest", "cve", "sla"}, nil)
	slaStartDesc = prometheus.NewDesc("kubescape_workload_finding_sla_start_timestamp_seconds",
		"Unix time the SLA term that set the deadline of a finding counts from.",
		[]string{"namespace", "workload", "kind", "container", "digest", "cve", "sla"}, nil)
	feedSuccessDesc = prometheus.NewDesc("kubescape_cve_exporter_feed_last_success_timestamp_seconds",
		"Unix time of the last successful download of a feed.", []string{"feed"}, nil)
	feedDataDesc = prometheus.NewDesc("kubescape_cve_exporter_feed_data_timestamp_seconds",
		"Unix time the feed's data was published (EPSS score_date, KEV dateReleased).", []string{"feed"}, nil)
)

// Collector serves the last complete Snapshot and the last downloaded EPSS, KEV, EUVD, frameworks and sections feeds.
// Scrapes never read the storage API or the feeds.
type Collector struct {
	mu          sync.RWMutex
	snap        Snapshot
	ids         map[string]string // vulnerability IDs in the snapshot → the ID to look up in the feeds
	findings    []Finding         // rebuilt as a whole when the snapshot, a feed it reads or a date changes
	lastSuccess time.Time
	epss        map[string]EPSS
	kev         map[string]KEVEntry
	euvd        map[string]EUVDEntry
	exploited   map[string]Exploited // kev and euvd merged; replaced as a whole when either changes
	frameworks  FrameworksFeed
	sections    SectionsFeed
	feedAt      map[string]time.Time // last successful download per feed
	dataAt      map[string]time.Time // publication time of the downloaded data per feed
	sla         SLA
	// dates is keyed by the ID the feeds use (the CVE of an alias). Unlike everything above it only grows: a date is
	// looked up or noted once and stays true.
	dates         Dates
	datesChanged  bool // since TakeDates
	rememberFixes bool
}

// NewCollector starts from the dates of the cache, if any. rememberFixes says there is a cache to keep the fix-seen
// dates in: without one a restart would set every clock to now, so they are then not kept at all.
func NewCollector(sla SLA, d Dates, rememberFixes bool) *Collector {
	if d.Published == nil {
		d.Published = map[string]time.Time{}
	}
	if d.FixSeen == nil {
		d.FixSeen = map[string]time.Time{}
	}
	if d.Seen == nil {
		d.Seen = map[string]Seen{}
	}
	return &Collector{feedAt: map[string]time.Time{}, dataAt: map[string]time.Time{}, sla: sla, dates: d,
		rememberFixes: rememberFixes}
}

// Set replaces the served snapshot; at is the time of the list it was built from.
func (c *Collector) Set(s Snapshot, at time.Time) {
	ids := map[string]string{}
	for _, v := range s.ImageVulns {
		ids[v.CVE] = v.CVE
	}
	for _, r := range s.Relevant {
		ids[r.CVE] = r.CVE
	}
	for id, cve := range s.Aliases {
		if _, ok := ids[id]; ok {
			ids[id] = cve
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.snap, c.ids, c.lastSuccess = s, ids, at
	if c.rememberFixes {
		for _, v := range s.ImageVulns {
			if _, seen := c.dates.FixSeen[ids[v.CVE]]; v.FixState == "fixed" && !seen {
				c.dates.FixSeen[ids[v.CVE]], c.datesChanged = at, true
			}
		}
	}
	c.rebuildFindings()
	if c.rememberFixes {
		for _, f := range c.findings {
			k := seenKey(f)
			seen, ok := c.dates.Seen[k]
			if !ok {
				seen.First = at
			}
			// Per hour, not per round: the cache file is written after every change, and the grace is a day. On the
			// hour for all of them, or each finding would bring its own write per hour.
			if !ok || at.Truncate(time.Hour).After(seen.Last) {
				seen.Last = at
				c.dates.Seen[k], c.datesChanged = seen, true
			}
		}
		for k, seen := range c.dates.Seen {
			if at.Sub(seen.Last) > seenGrace {
				delete(c.dates.Seen, k)
				c.datesChanged = true
			}
		}
		// Again: a deadline that counts from the first sighting needs the ones of this round.
		c.rebuildFindings()
	}
}

// MissingPublished returns the CVE IDs on the cluster without a publication date: the loaded ones first, as they carry
// the deadlines, each part sorted. Only CVE IDs: a GHSA or GO ID without a CVE alias has no CVE Record.
func (c *Collector) MissingPublished() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	loaded := map[string]bool{}
	for _, r := range c.snap.Relevant {
		loaded[c.ids[r.CVE]] = true
	}
	missing := map[string]bool{}
	for _, cve := range c.ids {
		if _, ok := c.dates.Published[cve]; !ok && strings.HasPrefix(cve, "CVE-") {
			missing[cve] = true
		}
	}
	return slices.SortedFunc(maps.Keys(missing), func(a, b string) int {
		if loaded[a] != loaded[b] {
			if loaded[a] {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
}

// AddPublished adds publication dates. sourceOK says the source answered every lookup of the round, which counts as a
// successful download of the "cve" feed; at is the time of the round.
func (c *Collector) AddPublished(found map[string]time.Time, sourceOK bool, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if sourceOK {
		c.feedAt["cve"] = at
	}
	if len(found) == 0 {
		return
	}
	maps.Copy(c.dates.Published, found)
	c.datesChanged = true
	c.rebuildFindings()
}

// TakeDates returns a copy of the dates when they changed since the last call, for the cache.
func (c *Collector) TakeDates() (Dates, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.datesChanged {
		return Dates{}, false
	}
	c.datesChanged = false
	return Dates{Published: maps.Clone(c.dates.Published), FixSeen: maps.Clone(c.dates.FixSeen),
		Seen: maps.Clone(c.dates.Seen)}, true
}

// SetEPSS replaces the EPSS scores; at is the time of the download.
func (c *Collector) SetEPSS(f EPSSFeed, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.epss, c.feedAt["epss"], c.dataAt["epss"] = f.Scores, at, f.Date
	c.rebuildFindings()
}

// SetKEV replaces the KEV catalog; at is the time of the download.
func (c *Collector) SetKEV(f KEVFeed, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.kev, c.feedAt["kev"], c.dataAt["kev"] = f.Entries, at, f.Released
	c.exploited = mergeExploited(c.kev, c.euvd)
	c.rebuildFindings()
}

// SetEUVD replaces ENISA's exploited list; at is the time of the download. The list has no publication date, so no
// data timestamp.
func (c *Collector) SetEUVD(f EUVDFeed, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.euvd, c.feedAt["euvd"] = f.Entries, at
	c.exploited = mergeExploited(c.kev, c.euvd)
	c.rebuildFindings()
}

// Records returns the findings as the findings log reports them, from the same snapshot, feeds and dates as the series.
func (c *Collector) Records() []Record {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return BuildRecords(c.findings, c.snap, c.exploited, c.epss, c.dates.Published)
}

// rebuildFindings replaces the findings from the snapshot, the feeds and the dates as they are now. The caller holds
// the write lock: the set changes as a whole with either input, so a scrape never sees the findings of an old snapshot
// next to a new one, or of old feeds.
// ponytail: the lock is held for one pass over the relevant series; build outside it and swap if scrapes ever wait.
func (c *Collector) rebuildFindings() {
	c.findings = BuildFindings(c.snap, c.exploited, c.epss, c.dates, c.sla)
}

// SetFrameworks replaces the control-to-framework mapping; at is the time of the download. The CSV has no
// publication date, so there is no data timestamp.
func (c *Collector) SetFrameworks(f FrameworksFeed, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.frameworks, c.feedAt["frameworks"] = f, at
}

// SetSections replaces the CIS sections; at is the time of the download. The feed has no publication date either.
func (c *Collector) SetSections(f SectionsFeed, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sections, c.feedAt["sections"] = f, at
}

func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{imageInfoDesc, imageVulnDesc, relevantDesc, findingDesc, exposureDesc, lastSuccessDesc,
		epssScoreDesc, epssPercentileDesc, kevDesc, publishedDesc, fixSeenDesc, dueDesc, slaStartDesc, feedSuccessDesc,
		feedDataDesc,
		postureResourcesDesc, postureFailedDesc, postureInfoDesc, postureFrameworkDesc, postureSectionDesc, postureLastScanDesc} {
		ch <- d
	}
}

func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	gauge := func(d *prometheus.Desc, v float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, v, labels...)
	}
	for feed, at := range c.feedAt {
		gauge(feedSuccessDesc, float64(at.Unix()), feed)
	}
	for feed, at := range c.dataAt {
		gauge(feedDataDesc, float64(at.Unix()), feed)
	}
	if c.lastSuccess.IsZero() {
		return
	}
	for _, i := range c.snap.Images {
		gauge(imageInfoDesc, 1, i.Image, i.Digest, i.Tag)
	}
	for _, v := range c.snap.ImageVulns {
		gauge(imageVulnDesc, 1, v.Image, v.Digest, v.Tag, v.CVE, v.Severity, v.Package, v.Version, v.FixedVersion,
			v.FixState)
	}
	for _, r := range c.snap.Relevant {
		gauge(relevantDesc, 1, r.Namespace, r.Workload, r.Kind, r.Container, r.Digest, r.CVE, r.Package, r.Version)
	}
	for _, f := range c.findings {
		gauge(findingDesc, 1, f.Namespace, f.Workload, f.Kind, f.Container, f.Digest, f.CVE, f.Severity,
			strconv.FormatBool(f.Fixable), strconv.FormatBool(f.KEV), strconv.FormatBool(f.Exposed),
			strconv.FormatBool(f.EPSSHigh), strconv.Itoa(f.Priority))
		if !f.Due.IsZero() {
			gauge(dueDesc, float64(f.Due.Unix()), f.Namespace, f.Workload, f.Kind, f.Container, f.Digest, f.CVE, f.SLA)
			gauge(slaStartDesc, float64(f.From.Unix()), f.Namespace, f.Workload, f.Kind, f.Container, f.Digest, f.CVE,
				f.SLA)
		}
	}
	for _, e := range c.snap.Exposures {
		gauge(exposureDesc, 1, e.Namespace, e.Workload, e.Kind, e.Via, e.Gateway, e.Hostname, e.Access)
	}
	// Only for the vulnerabilities on this cluster: the feeds hold all known CVEs.
	for id, cve := range c.ids {
		if e, ok := c.epss[cve]; ok {
			gauge(epssScoreDesc, e.Score, id)
			gauge(epssPercentileDesc, e.Percentile, id)
		}
		if x, ok := c.exploited[cve]; ok {
			gauge(kevDesc, 1, id, x.Ransomware, x.Source, x.EUVD)
		}
		// The dates fill in as the lookups finish: a CVE without a series is not known yet, not undated.
		if t, ok := c.dates.Published[cve]; ok {
			gauge(publishedDesc, float64(t.Unix()), id)
		}
		if t, ok := c.dates.FixSeen[cve]; ok {
			gauge(fixSeenDesc, float64(t.Unix()), id)
		}
	}
	p := c.snap.Posture
	for _, n := range p.Counts {
		gauge(postureResourcesDesc, float64(n.Resources), n.Namespace, n.Control, n.Status)
	}
	for _, f := range p.Failed {
		gauge(postureFailedDesc, 1, f.Namespace, f.Kind, f.Name, f.Binding, f.Control)
	}
	// Info only for the controls on this cluster; the dashboard needs every control of a framework to score it.
	for control, severity := range p.Severity {
		gauge(postureInfoDesc, 1, control, cmp.Or(c.frameworks.Names[control], control), severity)
		if len(c.frameworks.Frameworks[control]) == 0 {
			gauge(postureFrameworkDesc, 1, "unmapped", control)
		}
	}
	for control, fws := range c.frameworks.Frameworks {
		for _, fw := range fws {
			gauge(postureFrameworkDesc, 1, fw, control)
		}
	}
	for _, s := range c.sections.Sections {
		for _, control := range s.Controls {
			gauge(postureSectionDesc, 1, s.Framework, s.ID, s.Name, control)
		}
	}
	if !p.LastScan.IsZero() {
		gauge(postureLastScanDesc, float64(p.LastScan.Unix()))
	}
	gauge(lastSuccessDesc, float64(c.lastSuccess.Unix()))
}
