package main

import (
	"slices"
	"testing"
)

func TestPriority(t *testing.T) {
	for _, tc := range []struct {
		f    Finding
		want int
	}{
		{Finding{KEV: true, Exposed: true, Severity: "low"}, 1},
		{Finding{Severity: "critical", Exposed: true, EPSSHigh: true, Fixable: true}, 2},
		{Finding{KEV: true, Severity: "critical", Fixable: true}, 3},
		{Finding{EPSSHigh: true, Severity: "critical", Fixable: true}, 4},
		{Finding{Severity: "critical", Fixable: true}, 5},
		{Finding{Severity: "critical"}, 6},
		{Finding{Severity: "high", Exposed: true, Fixable: true}, 7},
		{Finding{Severity: "unknown"}, 7},
	} {
		if got := priority(tc.f); got != tc.want {
			t.Errorf("priority(%+v) = %d, want %d", tc.f, got, tc.want)
		}
	}
}

func rel(workload, kind, container, digest, cve, pkg string) RelevantVuln {
	return RelevantVuln{"app", workload, kind, container, digest, cve, pkg, "1.0"}
}

func vuln(digest, cve, severity, pkg, fixState string) ImageVuln {
	return ImageVuln{"img", digest, "1", cve, severity, pkg, "1.0", "", fixState}
}

func TestBuildFindings(t *testing.T) {
	s := Snapshot{
		Relevant: []RelevantVuln{
			rel("web", "Deployment", "nginx", digestA, "CVE-1", "openssl"),
			rel("web", "Deployment", "nginx", digestA, "CVE-1", "libssl"),  // same CVE, second package
			rel("web", "Deployment", "nginx", digestB, "CVE-1", "openssl"), // rollout: both digests run
			rel("web", "Deployment", "nginx", digestA, "GHSA-x", "net"),
			rel("web", "Deployment", "nginx", digestA, "CVE-3", "zlib"),    // no image series
			rel("web", "Deployment", "old", digestA, "CVE-1", "openssl"),   // container does not run
			rel("web", "Deployment", "init", digestA, "CVE-1", "openssl"),  // init container only
			rel("batch", "Job", "nginx", digestA, "CVE-1", "openssl"),      // kind without alerts
			rel("db", "StatefulSet", "nginx", digestA, "CVE-1", "openssl"), // not exposed
		},
		ImageVulns: []ImageVuln{
			vuln(digestA, "CVE-1", "high", "openssl", "not-fixed"),
			vuln(digestA, "CVE-1", "critical", "libssl", "fixed"),
			vuln(digestB, "CVE-1", "high", "openssl", "unknown"),
			vuln(digestA, "GHSA-x", "medium", "net", "fixed"),
		},
		Exposures: []Exposure{{"app", "web", "Deployment", "HTTPRoute", "gw/ext", "a.example", "restricted"}},
		Aliases:   map[string]string{"GHSA-x": "CVE-9"},
		Running: []RunningContainer{{"app", "init", digestA, true}, {"app", "nginx", digestA, false},
			{"app", "nginx", digestB, false}},
	}
	// Only ENISA lists it, and the finding is a GHSA ID: its CVE alias is looked up.
	kev := map[string]Exploited{"CVE-9": {Source: "enisa"}}
	epss := map[string]EPSS{"CVE-1": {0.1, 0.9}, "CVE-3": {0.0999, 0.9}}

	want := []Finding{
		{"app", "db", "StatefulSet", "nginx", digestA, "CVE-1", "high", false, false, false, true, 4},
		{"app", "web", "Deployment", "nginx", digestA, "CVE-1", "critical", true, false, true, true, 2},
		{"app", "web", "Deployment", "nginx", digestA, "CVE-3", "unknown", false, false, true, false, 7},
		{"app", "web", "Deployment", "nginx", digestA, "GHSA-x", "medium", true, true, true, false, 1},
		{"app", "web", "Deployment", "nginx", digestB, "CVE-1", "high", false, false, true, true, 4},
	}
	if got := BuildFindings(s, kev, epss); !slices.Equal(got, want) {
		t.Fatalf("got:\n%+v\nwant:\n%+v", got, want)
	}
}

// No feed downloaded yet, or the feeds are switched off: findings without exploit data, not none.
func TestBuildFindingsWithoutFeeds(t *testing.T) {
	s := Snapshot{
		Relevant: []RelevantVuln{rel("web", "Deployment", "nginx", digestA, "CVE-1", "openssl")},
		Running:  []RunningContainer{{"app", "nginx", digestA, false}},
	}
	want := []Finding{{"app", "web", "Deployment", "nginx", digestA, "CVE-1", "unknown", false, false, false, false, 7}}
	if got := BuildFindings(s, nil, nil); !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
