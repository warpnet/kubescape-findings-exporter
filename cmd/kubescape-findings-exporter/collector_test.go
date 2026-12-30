package main

import (
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestCollectorExposition(t *testing.T) {
	c := NewCollector()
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
	c := NewCollector()
	c.Set(Snapshot{
		ImageVulns: []ImageVuln{
			{"app", digestA, "1", "CVE-2026-1", "critical", "openssl", "3.0.1", "3.0.2", "fixed"},
			{"app", digestA, "1", "GHSA-aaaa-bbbb-cccc", "high", "golang.org/x/net", "v0.59.0", "0.60.0", "fixed"},
		},
		Aliases: map[string]string{"GHSA-aaaa-bbbb-cccc": "CVE-2026-9"},
	}, time.Unix(1700000000, 0))
	c.SetEPSS(EPSSFeed{Scores: map[string]EPSS{"CVE-2026-1": {0.5, 0.95}, "CVE-2026-9": {0.25, 0.9},
		"CVE-1999-1": {0.9, 0.99}}, Date: time.Unix(1699990000, 0)}, time.Unix(1700000100, 0))
	c.SetKEV(KEVFeed{Entries: map[string]string{"CVE-2026-9": "known", "CVE-1999-1": "unknown"},
		Released: time.Unix(1699900000, 0)}, time.Unix(1700000200, 0))
	// No publication date: a download time, no data time.
	c.SetEUVD(EUVDFeed{Entries: map[string]EUVDEntry{"CVE-2026-1": {"EUVD-2026-1", false, true}}},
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
	c := NewCollector()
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
	c := NewCollector()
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
	c := NewCollector()
	c.SetKEV(KEVFeed{Entries: map[string]string{"CVE-2024-1": "known"}, Released: time.Unix(1699900000, 0)},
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
	c := NewCollector()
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
		"CVE-2024-1": {"EUVD-2024-1", true, true}, "CVE-2024-2": {"EUVD-2024-2", false, true},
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
	c.SetKEV(KEVFeed{Entries: map[string]string{"CVE-2024-1": "known"}, Released: time.Unix(1699900000, 0)},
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
