package main

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestCollectorExposition(t *testing.T) {
	c := NewCollector(SLA{}, Dates{}, false)
	if n := testutil.CollectAndCount(c); n != 0 {
		t.Fatalf("a collector without a snapshot exposes %d series, want 0", n)
	}

	c.Set(Snapshot{
		Images: []ImageInfo{{"docker.io/library/nginx", digestA, "1.27"}},
		ImageVulns: []ImageVuln{{"docker.io/library/nginx", digestA, "1.27", "CVE-2024-1", "critical", "openssl",
			"3.0.1", "3.0.2", "fixed"}},
		Relevant:  []RelevantVuln{{"app", "web", "Deployment", "nginx", digestA, "CVE-2024-1", "openssl", "3.0.1"}},
		Exposures: []Exposure{{"app", "web", "Deployment", "HTTPRoute", "cilium/ext", "a.example", "public"}},
	}, time.Unix(1700000000, 0))

	want := `
# HELP kubescape_image_info Image (digest) with a Kubescape scan result.
# TYPE kubescape_image_info gauge
kubescape_image_info{digest="` + digestA + `",image="docker.io/library/nginx",tag="1.27"} 1
# HELP kubescape_image_vulnerability CVE in one package version of an image, from the Kubescape scan.
# TYPE kubescape_image_vulnerability gauge
kubescape_image_vulnerability{cve="CVE-2024-1",digest="` + digestA + `",fix_state="fixed",fixed_version="3.0.2",image="docker.io/library/nginx",package="openssl",severity="critical",tag="1.27",version="3.0.1"} 1
# HELP kubescape_workload_vulnerability_relevant CVE whose package a workload container loads at runtime.
# TYPE kubescape_workload_vulnerability_relevant gauge
kubescape_workload_vulnerability_relevant{container="nginx",cve="CVE-2024-1",digest="` + digestA + `",kind="Deployment",namespace="app",package="openssl",version="3.0.1",workload="web"} 1
# HELP kubescape_workload_exposure_info Workload reachable from outside the cluster, with its entry point.
# TYPE kubescape_workload_exposure_info gauge
kubescape_workload_exposure_info{access="public",gateway="cilium/ext",hostname="a.example",kind="Deployment",namespace="app",via="HTTPRoute",workload="web"} 1
# HELP kubescape_cve_exporter_last_success_timestamp_seconds Unix time of the last complete list of Kubescape vulnerability manifests.
# TYPE kubescape_cve_exporter_last_success_timestamp_seconds gauge
kubescape_cve_exporter_last_success_timestamp_seconds 1.7e+09
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
}

func TestCollectorFeeds(t *testing.T) {
	c := NewCollector(SLA{}, Dates{}, false)
	c.Set(Snapshot{
		ImageVulns: []ImageVuln{
			{"app", digestA, "1", "CVE-2026-1", "critical", "openssl", "3.0.1", "3.0.2", "fixed"},
			{"app", digestA, "1", "GHSA-aaaa-bbbb-cccc", "high", "golang.org/x/net", "v0.59.0", "0.60.0", "fixed"},
		},
		Aliases: map[string]string{"GHSA-aaaa-bbbb-cccc": "CVE-2026-9"},
	}, time.Unix(1700000000, 0))
	c.SetEPSS(EPSSFeed{Scores: map[string]EPSS{"CVE-2026-1": {0.5, 0.95}, "CVE-2026-9": {0.25, 0.9},
		"CVE-1999-1": {0.9, 0.99}}, Date: time.Unix(1699990000, 0)}, time.Unix(1700000100, 0))
	c.SetKEV(KEVFeed{Entries: map[string]KEVEntry{"CVE-2026-9": {Ransomware: "known"}, "CVE-1999-1": {Ransomware: "unknown"}},
		Released: time.Unix(1699900000, 0)}, time.Unix(1700000200, 0))
	// No publication date: a download time, no data time.
	c.SetEUVD(EUVDFeed{Entries: map[string]EUVDEntry{"CVE-2026-1": {ID: "EUVD-2026-1", ENISA: true}}},
		time.Unix(1700000300, 0))

	want := `
# HELP kubescape_cve_epss_score EPSS: probability that the CVE is exploited in the next 30 days (FIRST).
# TYPE kubescape_cve_epss_score gauge
kubescape_cve_epss_score{cve="CVE-2026-1"} 0.5
kubescape_cve_epss_score{cve="GHSA-aaaa-bbbb-cccc"} 0.25
# HELP kubescape_cve_epss_percentile EPSS percentile: share of all CVEs with a lower or equal score.
# TYPE kubescape_cve_epss_percentile gauge
kubescape_cve_epss_percentile{cve="CVE-2026-1"} 0.95
kubescape_cve_epss_percentile{cve="GHSA-aaaa-bbbb-cccc"} 0.9
# HELP kubescape_cve_kev CVE known to be exploited in the wild: on CISA's KEV catalog or ENISA's EUVD exploited list.
# TYPE kubescape_cve_kev gauge
kubescape_cve_kev{cve="CVE-2026-1",euvd="EUVD-2026-1",ransomware="unknown",source="enisa"} 1
kubescape_cve_kev{cve="GHSA-aaaa-bbbb-cccc",euvd="",ransomware="known",source="cisa"} 1
# HELP kubescape_cve_exporter_feed_last_success_timestamp_seconds Unix time of the last successful download of a feed.
# TYPE kubescape_cve_exporter_feed_last_success_timestamp_seconds gauge
kubescape_cve_exporter_feed_last_success_timestamp_seconds{feed="epss"} 1.7000001e+09
kubescape_cve_exporter_feed_last_success_timestamp_seconds{feed="euvd"} 1.7000003e+09
kubescape_cve_exporter_feed_last_success_timestamp_seconds{feed="kev"} 1.7000002e+09
# HELP kubescape_cve_exporter_feed_data_timestamp_seconds Unix time the feed's data was published (EPSS score_date, KEV dateReleased).
# TYPE kubescape_cve_exporter_feed_data_timestamp_seconds gauge
kubescape_cve_exporter_feed_data_timestamp_seconds{feed="epss"} 1.69999e+09
kubescape_cve_exporter_feed_data_timestamp_seconds{feed="kev"} 1.6999e+09
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want), "kubescape_cve_epss_score",
		"kubescape_cve_epss_percentile", "kubescape_cve_kev",
		"kubescape_cve_exporter_feed_last_success_timestamp_seconds",
		"kubescape_cve_exporter_feed_data_timestamp_seconds"); err != nil {
		t.Fatal(err)
	}
}

var testPosture = Posture{
	Counts: []ControlCount{{"", "C-0035", "failed", 1}, {"app", "C-0013", "failed", 1},
		{"app", "C-0013", "passed", 2}},
	Failed: []ResourceFailed{{"", "ServiceAccount", "deployer", "ClusterRoleBinding/deployer", "C-0035"},
		{"app", "Deployment", "web", "", "C-0013"}},
	Severity: map[string]string{"C-0013": "medium", "C-0035": "high"},
	LastScan: time.Unix(1699999000, 0),
}

func TestCollectPosture(t *testing.T) {
	c := NewCollector(SLA{}, Dates{}, false)
	c.Set(Snapshot{Posture: testPosture}, time.Unix(1700000000, 0))
	// C-0057 is not on the cluster but is in the feed: it still gets framework series; C-0035 is unknown to the feed.
	c.SetFrameworks(FrameworksFeed{
		Frameworks: map[string][]string{"C-0013": {"AllControls", "NSA"}, "C-0057": {"AllControls"}},
		Names:      map[string]string{"C-0013": "Non-root containers", "C-0057": "Privileged container"},
	}, time.Unix(1700000300, 0))
	c.SetSections(SectionsFeed{Sections: []Section{{"cis-v1.12.0", "5", "Policies", []string{"C-0013", "C-0057"}}}},
		time.Unix(1700000400, 0))

	want := `
# HELP kubescape_posture_control_resources Resources with one status for one Kubescape control, per namespace.
# TYPE kubescape_posture_control_resources gauge
kubescape_posture_control_resources{control="C-0035",namespace="",status="failed"} 1
kubescape_posture_control_resources{control="C-0013",namespace="app",status="failed"} 1
kubescape_posture_control_resources{control="C-0013",namespace="app",status="passed"} 2
# HELP kubescape_posture_resource_failed Resource failing a Kubescape control; binding is set for RBAC subjects.
# TYPE kubescape_posture_resource_failed gauge
kubescape_posture_resource_failed{binding="ClusterRoleBinding/deployer",control="C-0035",kind="ServiceAccount",name="deployer",namespace=""} 1
kubescape_posture_resource_failed{binding="",control="C-0013",kind="Deployment",name="web",namespace="app"} 1
# HELP kubescape_posture_control_info Kubescape control on the cluster, with its name and severity.
# TYPE kubescape_posture_control_info gauge
kubescape_posture_control_info{control="C-0013",name="Non-root containers",severity="medium"} 1
kubescape_posture_control_info{control="C-0035",name="C-0035",severity="high"} 1
# HELP kubescape_posture_framework_control Framework a Kubescape control belongs to: every control of regolibrary's frameworks; unmapped for a control on the cluster that the feed does not know.
# TYPE kubescape_posture_framework_control gauge
kubescape_posture_framework_control{control="C-0013",framework="AllControls"} 1
kubescape_posture_framework_control{control="C-0013",framework="NSA"} 1
kubescape_posture_framework_control{control="C-0035",framework="unmapped"} 1
kubescape_posture_framework_control{control="C-0057",framework="AllControls"} 1
# HELP kubescape_posture_framework_section CIS section a Kubescape control belongs to, from regolibrary's frameworks.
# TYPE kubescape_posture_framework_section gauge
kubescape_posture_framework_section{control="C-0013",framework="cis-v1.12.0",section="5",section_name="Policies"} 1
kubescape_posture_framework_section{control="C-0057",framework="cis-v1.12.0",section="5",section_name="Policies"} 1
# HELP kubescape_posture_last_scan_timestamp_seconds Unix time of the newest Kubescape configuration scan report.
# TYPE kubescape_posture_last_scan_timestamp_seconds gauge
kubescape_posture_last_scan_timestamp_seconds 1.699999e+09
# HELP kubescape_cve_exporter_feed_last_success_timestamp_seconds Unix time of the last successful download of a feed.
# TYPE kubescape_cve_exporter_feed_last_success_timestamp_seconds gauge
kubescape_cve_exporter_feed_last_success_timestamp_seconds{feed="frameworks"} 1.7000003e+09
kubescape_cve_exporter_feed_last_success_timestamp_seconds{feed="sections"} 1.7000004e+09
`
	names := []string{"kubescape_posture_control_resources", "kubescape_posture_resource_failed",
		"kubescape_posture_control_info", "kubescape_posture_framework_control",
		"kubescape_posture_framework_section", "kubescape_posture_last_scan_timestamp_seconds", "kubescape_cve_exporter_feed_last_success_timestamp_seconds",
		"kubescape_cve_exporter_feed_data_timestamp_seconds"}
	if err := testutil.CollectAndCompare(c, strings.NewReader(want), names...); err != nil {
		t.Fatal(err)
	}
}

func TestCollectPostureWithoutFrameworks(t *testing.T) {
	c := NewCollector(SLA{}, Dates{}, false)
	p := testPosture
	p.LastScan = time.Time{}
	c.Set(Snapshot{Posture: p}, time.Unix(1700000000, 0))

	want := `
# HELP kubescape_posture_control_info Kubescape control on the cluster, with its name and severity.
# TYPE kubescape_posture_control_info gauge
kubescape_posture_control_info{control="C-0013",name="C-0013",severity="medium"} 1
kubescape_posture_control_info{control="C-0035",name="C-0035",severity="high"} 1
# HELP kubescape_posture_framework_control Framework a Kubescape control belongs to: every control of regolibrary's frameworks; unmapped for a control on the cluster that the feed does not know.
# TYPE kubescape_posture_framework_control gauge
kubescape_posture_framework_control{control="C-0013",framework="unmapped"} 1
kubescape_posture_framework_control{control="C-0035",framework="unmapped"} 1
`
	// No report time: no last_scan series.
	if err := testutil.CollectAndCompare(c, strings.NewReader(want), "kubescape_posture_control_info",
		"kubescape_posture_framework_control", "kubescape_posture_last_scan_timestamp_seconds"); err != nil {
		t.Fatal(err)
	}
}

// The findings follow the snapshot and the feeds in either order, without waiting for the next refresh.
func TestCollectorFindings(t *testing.T) {
	c := NewCollector(SLA{}, Dates{}, false)
	c.SetKEV(KEVFeed{Entries: map[string]KEVEntry{"CVE-2024-1": {Ransomware: "known"}}, Released: time.Unix(1699900000, 0)},
		time.Unix(1700000200, 0))
	if n := testutil.CollectAndCount(c, "kubescape_workload_finding"); n != 0 {
		t.Fatalf("%d findings before the first snapshot, want 0", n)
	}
	c.Set(Snapshot{
		ImageVulns: []ImageVuln{{"docker.io/library/nginx", digestA, "1.27", "CVE-2024-1", "critical", "openssl",
			"3.0.1", "3.0.2", "fixed"}},
		Relevant: []RelevantVuln{{"app", "web", "Deployment", "nginx", digestA, "CVE-2024-1", "openssl", "3.0.1"}},
		Running:  []RunningContainer{{"app", "nginx", digestA, false}},
	}, time.Unix(1700000000, 0))

	finding := func(epssHigh, priority string) string {
		return `
# HELP kubescape_workload_finding Loaded CVE in a running container of a Deployment, StatefulSet or DaemonSet, with what decides its urgency.
# TYPE kubescape_workload_finding gauge
kubescape_workload_finding{container="nginx",cve="CVE-2024-1",digest="` + digestA + `",epss_high="` + epssHigh +
			`",exposed="false",fixable="true",kev="true",kind="Deployment",namespace="app",priority="` + priority +
			`",severity="critical",workload="web"} 1
`
	}
	if err := testutil.CollectAndCompare(c, strings.NewReader(finding("false", "3")),
		"kubescape_workload_finding"); err != nil {
		t.Fatal(err)
	}
	c.SetEPSS(EPSSFeed{Scores: map[string]EPSS{"CVE-2024-1": {0.5, 0.95}}, Date: time.Unix(1699990000, 0)},
		time.Unix(1700000100, 0))
	if err := testutil.CollectAndCompare(c, strings.NewReader(finding("true", "3")),
		"kubescape_workload_finding"); err != nil {
		t.Fatal(err)
	}
}

// The two lists in either order, and a CVE only ENISA lists that a finding reaches through its GHSA alias.
func TestCollectorMergesTheExploitedLists(t *testing.T) {
	c := NewCollector(SLA{}, Dates{}, false)
	c.Set(Snapshot{
		ImageVulns: []ImageVuln{
			{"img", digestA, "1", "CVE-2024-1", "high", "openssl", "3.0.1", "", "not-fixed"},
			{"img", digestA, "1", "GHSA-x", "high", "net", "1.0", "", "not-fixed"},
		},
		Relevant: []RelevantVuln{
			{"app", "web", "Deployment", "nginx", digestA, "CVE-2024-1", "openssl", "3.0.1"},
			{"app", "web", "Deployment", "nginx", digestA, "GHSA-x", "net", "1.0"},
		},
		Aliases: map[string]string{"GHSA-x": "CVE-2024-2"},
		Running: []RunningContainer{{"app", "nginx", digestA, false}},
	}, time.Unix(1700000000, 0))
	c.SetEUVD(EUVDFeed{Entries: map[string]EUVDEntry{
		"CVE-2024-1": {ID: "EUVD-2024-1", CISA: true, ENISA: true}, "CVE-2024-2": {ID: "EUVD-2024-2", ENISA: true},
	}}, time.Unix(1700000100, 0))

	kev := func(ransomware string) string {
		return `
# HELP kubescape_cve_kev CVE known to be exploited in the wild: on CISA's KEV catalog or ENISA's EUVD exploited list.
# TYPE kubescape_cve_kev gauge
kubescape_cve_kev{cve="CVE-2024-1",euvd="EUVD-2024-1",ransomware="` + ransomware + `",source="cisa,enisa"} 1
kubescape_cve_kev{cve="GHSA-x",euvd="EUVD-2024-2",ransomware="unknown",source="enisa"} 1
`
	}
	if err := testutil.CollectAndCompare(c, strings.NewReader(kev("unknown")), "kubescape_cve_kev"); err != nil {
		t.Fatal(err)
	}
	c.SetKEV(KEVFeed{Entries: map[string]KEVEntry{"CVE-2024-1": {Ransomware: "known"}}, Released: time.Unix(1699900000, 0)},
		time.Unix(1700000200, 0))
	if err := testutil.CollectAndCompare(c, strings.NewReader(kev("known")), "kubescape_cve_kev"); err != nil {
		t.Fatal(err)
	}
	if len(c.findings) != 2 {
		t.Fatalf("%d findings, want 2", len(c.findings))
	}
	for _, f := range c.findings {
		if !f.KEV {
			t.Errorf("%s: kev false, want true", f.CVE)
		}
	}
}

// datesSnapshot has a critical finding with a fix, a high GHSA finding without one, and a CVE in an image only.
func datesSnapshot() Snapshot {
	return Snapshot{
		ImageVulns: []ImageVuln{
			{"docker.io/library/nginx", digestA, "1.27", "CVE-2024-1", "critical", "openssl", "3.0.1", "3.0.2", "fixed"},
			{"docker.io/library/nginx", digestA, "1.27", "GHSA-x", "high", "net", "1.0", "", "not-fixed"},
			{"docker.io/library/nginx", digestA, "1.27", "CVE-2024-3", "medium", "zlib", "1.0", "", "not-fixed"},
		},
		Relevant: []RelevantVuln{
			{"app", "web", "Deployment", "nginx", digestA, "CVE-2024-1", "openssl", "3.0.1"},
			{"app", "web", "Deployment", "nginx", digestA, "GHSA-x", "net", "1.0"},
		},
		Aliases: map[string]string{"GHSA-x": "CVE-2024-2"},
		Running: []RunningContainer{{"app", "nginx", digestA, false}},
	}
}

const (
	dueSeries       = "kubescape_workload_finding_due_timestamp_seconds"
	publishedSeries = "kubescape_cve_published_timestamp_seconds"
	fixSeenSeries   = "kubescape_cve_fix_seen_timestamp_seconds"
)

func TestMissingPublishedLoadedFirst(t *testing.T) {
	c := NewCollector(testSLA, Dates{}, true)
	s := datesSnapshot()
	s.ImageVulns = append(s.ImageVulns,
		ImageVuln{"docker.io/library/nginx", digestA, "1.27", "CVE-2023-9", "low", "zlib", "1.0", "", "not-fixed"})
	c.Set(s, day(t, "2026-12-30"))
	// The loaded CVEs carry the deadlines, so they are asked before the older CVE-2023-9 that nothing loads.
	want := []string{"CVE-2024-1", "CVE-2024-2", "CVE-2023-9", "CVE-2024-3"}
	if got := c.MissingPublished(); !slices.Equal(got, want) {
		t.Fatalf("missing = %v, want %v", got, want)
	}
}

func TestCollectorDates(t *testing.T) {
	c := NewCollector(testSLA, Dates{}, true)
	set := day(t, "2026-12-30")
	c.Set(datesSnapshot(), set)
	if got := c.MissingPublished(); !slices.Equal(got, []string{"CVE-2024-1", "CVE-2024-2", "CVE-2024-3"}) {
		t.Fatalf("missing = %v", got)
	}
	if n := testutil.CollectAndCount(c, dueSeries, publishedSeries); n != 0 {
		t.Fatalf("%d series before any date is known, want 0", n)
	}
	if _, changed := c.TakeDates(); !changed {
		t.Fatal("the first fix seen is a change to save")
	}

	p1, p2 := day(t, "2026-12-01"), day(t, "2026-12-20")
	c.AddPublished(map[string]time.Time{"CVE-2024-1": p1, "CVE-2024-2": p2}, true, set.Add(time.Minute))
	unix := func(at time.Time) string { return strconv.FormatInt(at.Unix(), 10) }
	want := `
# HELP kubescape_cve_exporter_feed_last_success_timestamp_seconds Unix time of the last successful download of a feed.
# TYPE kubescape_cve_exporter_feed_last_success_timestamp_seconds gauge
kubescape_cve_exporter_feed_last_success_timestamp_seconds{feed="cve"} ` + unix(set.Add(time.Minute)) + `
# HELP kubescape_cve_fix_seen_timestamp_seconds Unix time this exporter first saw a fix for the CVE; not the day the fix was released.
# TYPE kubescape_cve_fix_seen_timestamp_seconds gauge
kubescape_cve_fix_seen_timestamp_seconds{cve="CVE-2024-1"} ` + unix(set) + `
# HELP kubescape_cve_published_timestamp_seconds Unix time the CVE was published, from its CVE Record.
# TYPE kubescape_cve_published_timestamp_seconds gauge
kubescape_cve_published_timestamp_seconds{cve="CVE-2024-1"} ` + unix(p1) + `
kubescape_cve_published_timestamp_seconds{cve="GHSA-x"} ` + unix(p2) + `
# HELP kubescape_workload_finding_due_timestamp_seconds Unix time a finding should be gone by, the earliest SLA term that applies; sla names the term.
# TYPE kubescape_workload_finding_due_timestamp_seconds gauge
kubescape_workload_finding_due_timestamp_seconds{container="nginx",cve="CVE-2024-1",digest="` + digestA +
		`",kind="Deployment",namespace="app",sla="critical",workload="web"} ` + unix(p1.Add(168*time.Hour)) + `
kubescape_workload_finding_due_timestamp_seconds{container="nginx",cve="GHSA-x",digest="` + digestA +
		`",kind="Deployment",namespace="app",sla="high",workload="web"} ` + unix(p2.Add(336*time.Hour)) + `
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want), dueSeries, publishedSeries, fixSeenSeries,
		"kubescape_cve_exporter_feed_last_success_timestamp_seconds"); err != nil {
		t.Fatal(err)
	}
	if got := c.MissingPublished(); !slices.Equal(got, []string{"CVE-2024-3"}) {
		t.Fatalf("missing after the round = %v", got)
	}
	if d, changed := c.TakeDates(); !changed || len(d.Published) != 2 || len(d.FixSeen) != 1 {
		t.Fatalf("TakeDates = %+v, %v", d, changed)
	}
	if _, changed := c.TakeDates(); changed {
		t.Fatal("nothing changed since the last TakeDates")
	}

	// A later snapshot does not move the clock of a fix seen before, and is nothing to save: the last sighting of a
	// finding is only written once an hour.
	c.Set(datesSnapshot(), set.Add(30*time.Minute))
	if d, changed := c.TakeDates(); changed {
		t.Fatalf("a snapshot without a new fix changed the dates: %+v", d)
	}
	// A round in which the source failed leaves the feed timestamp where it was.
	c.AddPublished(nil, false, set.Add(48*time.Hour))
	if err := testutil.CollectAndCompare(c, strings.NewReader(want), dueSeries, publishedSeries, fixSeenSeries,
		"kubescape_cve_exporter_feed_last_success_timestamp_seconds"); err != nil {
		t.Fatal(err)
	}
}

func TestCollectorSeen(t *testing.T) {
	sla := SLA{Critical: time.Hour, High: time.Hour, Other: time.Hour, From: fromSeen}
	c := NewCollector(sla, Dates{}, true)
	t0 := day(t, "2026-12-30")
	s, empty := datesSnapshot(), datesSnapshot()
	empty.Relevant = nil
	const k1, k2 = "app/Deployment/web/nginx/CVE-2024-1", "app/Deployment/web/nginx/GHSA-x"
	seen := func() map[string]Seen {
		d, _ := c.TakeDates()
		return d.Seen
	}
	first := func(when string, want time.Time) {
		t.Helper()
		d, changed := c.TakeDates()
		if !changed || len(d.Seen) != 2 || !d.Seen[k1].First.Equal(want) || !d.Seen[k2].First.Equal(want) {
			t.Fatalf("%s: seen %+v (changed %v), want both first seen at %v", when, d.Seen, changed, want)
		}
	}
	c.Set(s, t0)
	first("first round", t0)
	c.Set(s, t0.Add(time.Hour))
	if got := seen(); !got[k1].First.Equal(t0) || !got[k1].Last.Equal(t0.Add(time.Hour)) {
		t.Fatalf("second round: %+v, want first %v and last an hour later", got[k1], t0)
	}
	// A round without the findings (a rollout, scan data that lags) keeps their clocks.
	c.Set(empty, t0.Add(2*time.Hour))
	c.Set(s, t0.Add(3*time.Hour))
	first("after a gap", t0)
	// Another image of the same container that still has the CVE keeps the clock too.
	other := datesSnapshot()
	for i := range other.Relevant {
		other.Relevant[i].Digest = digestB
	}
	for i := range other.ImageVulns {
		other.ImageVulns[i].Digest = digestB
	}
	other.Running[0].Digest = digestB
	c.Set(other, t0.Add(4*time.Hour))
	first("another digest", t0)

	// The start series has the labels of the due series and the first sighting as its value.
	const startSeries = "kubescape_workload_finding_sla_start_timestamp_seconds"
	if n, m := testutil.CollectAndCount(c, startSeries), testutil.CollectAndCount(c, dueSeries); n != 2 || m != 2 {
		t.Fatalf("%d start and %d due series, want 2 and 2", n, m)
	}
	want := `
# HELP kubescape_workload_finding_sla_start_timestamp_seconds Unix time the SLA term that set the deadline of a finding counts from.
# TYPE kubescape_workload_finding_sla_start_timestamp_seconds gauge
kubescape_workload_finding_sla_start_timestamp_seconds{container="nginx",cve="CVE-2024-1",digest="` + digestB +
		`",kind="Deployment",namespace="app",sla="critical",workload="web"} ` + strconv.FormatInt(t0.Unix(), 10) + `
kubescape_workload_finding_sla_start_timestamp_seconds{container="nginx",cve="GHSA-x",digest="` + digestB +
		`",kind="Deployment",namespace="app",sla="high",workload="web"} ` + strconv.FormatInt(t0.Unix(), 10) + `
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want), startSeries); err != nil {
		t.Fatal(err)
	}

	// Unseen for more than a day: forgotten, and a return starts a new clock.
	c.Set(empty, t0.Add(30*time.Hour))
	if got := seen(); len(got) != 0 {
		t.Fatalf("a day unseen: %+v, want nothing remembered", got)
	}
	c.Set(s, t0.Add(31*time.Hour))
	first("a return after a day", t0.Add(31*time.Hour))

	// Without a cache directory a restart would start every clock again, so nothing is remembered.
	c = NewCollector(sla, Dates{}, false)
	c.Set(s, t0)
	if d, _ := c.TakeDates(); len(d.Seen) != 0 || testutil.CollectAndCount(c, dueSeries, startSeries) != 0 {
		t.Fatalf("without a cache: seen %+v, want nothing and no deadlines", d.Seen)
	}
}

// The cache file is written after every change: findings that appeared in different rounds must not each bring
// their own write per hour.
func TestCollectorSeenWritesOncePerHour(t *testing.T) {
	c := NewCollector(SLA{From: fromSeen}, Dates{}, true)
	t0 := day(t, "2026-12-30").Add(3 * time.Minute)
	one, both := datesSnapshot(), datesSnapshot()
	one.Relevant = one.Relevant[:1]
	c.Set(one, t0)
	c.Set(both, t0.Add(5*time.Minute))
	c.TakeDates()
	writes := 0
	for i := 2; i <= 36; i++ { // three hours of rounds, five minutes apart
		c.Set(both, t0.Add(time.Duration(i)*5*time.Minute))
		if _, changed := c.TakeDates(); changed {
			writes++
		}
	}
	if writes != 3 {
		t.Fatalf("%d writes in three hours, want one per hour", writes)
	}
}

// Without a cache directory a restart would set every fix clock to now, so there is none.
func TestCollectorWithoutCache(t *testing.T) {
	c := NewCollector(testSLA, Dates{}, false)
	c.Set(datesSnapshot(), day(t, "2026-12-30"))
	c.AddPublished(map[string]time.Time{"CVE-2024-1": day(t, "2026-12-01")}, true, day(t, "2026-12-30"))
	if n := testutil.CollectAndCount(c, fixSeenSeries); n != 0 {
		t.Fatalf("%d fix-seen series without a cache, want 0", n)
	}
	if n := testutil.CollectAndCount(c, publishedSeries, dueSeries); n != 2 {
		t.Fatalf("%d published and due series, want 2", n)
	}
}

// The default: dates without deadlines.
func TestCollectorWithoutSLA(t *testing.T) {
	c := NewCollector(SLA{}, Dates{}, true)
	c.Set(datesSnapshot(), day(t, "2026-12-30"))
	c.AddPublished(map[string]time.Time{"CVE-2024-1": day(t, "2026-12-01")}, true, day(t, "2026-12-30"))
	if n := testutil.CollectAndCount(c, dueSeries); n != 0 {
		t.Fatalf("%d due series without SLA terms, want 0", n)
	}
	if n := testutil.CollectAndCount(c, publishedSeries, fixSeenSeries); n != 2 {
		t.Fatalf("%d published and fix-seen series, want 2", n)
	}
}

func TestCollectorStartsFromTheCache(t *testing.T) {
	seen := day(t, "2026-11-01")
	c := NewCollector(testSLA, Dates{
		Published: map[string]time.Time{"CVE-2024-1": day(t, "2026-12-01")},
		FixSeen:   map[string]time.Time{"CVE-2024-1": seen},
	}, true)
	c.Set(datesSnapshot(), day(t, "2026-12-30"))
	if got := c.MissingPublished(); !slices.Equal(got, []string{"CVE-2024-2", "CVE-2024-3"}) {
		t.Fatalf("missing = %v, want the cached CVE left out", got)
	}
	want := `
# HELP kubescape_cve_fix_seen_timestamp_seconds Unix time this exporter first saw a fix for the CVE; not the day the fix was released.
# TYPE kubescape_cve_fix_seen_timestamp_seconds gauge
kubescape_cve_fix_seen_timestamp_seconds{cve="CVE-2024-1"} ` + strconv.FormatInt(seen.Unix(), 10) + `
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want), fixSeenSeries); err != nil {
		t.Fatal(err)
	}
	if n := testutil.CollectAndCount(c, dueSeries); n != 1 {
		t.Fatalf("%d due series straight from the cache, want 1", n)
	}
}
