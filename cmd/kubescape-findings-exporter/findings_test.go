package main

import (
	"slices"
	"testing"
	"time"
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
		{"app", "db", "StatefulSet", "nginx", digestA, "CVE-1", "high", false, false, false, true, 4, time.Time{}, ""},
		{"app", "web", "Deployment", "nginx", digestA, "CVE-1", "critical", true, false, true, true, 2, time.Time{}, ""},
		{"app", "web", "Deployment", "nginx", digestA, "CVE-3", "unknown", false, false, true, false, 7, time.Time{}, ""},
		{"app", "web", "Deployment", "nginx", digestA, "GHSA-x", "medium", true, true, true, false, 1, time.Time{}, ""},
		{"app", "web", "Deployment", "nginx", digestB, "CVE-1", "high", false, false, true, true, 4, time.Time{}, ""},
	}
	if got := BuildFindings(s, kev, epss, nil, SLA{}); !slices.Equal(got, want) {
		t.Fatalf("got:\n%+v\nwant:\n%+v", got, want)
	}
}

// No feed downloaded yet, or the feeds are switched off: findings without exploit data, not none.
func TestBuildFindingsWithoutFeeds(t *testing.T) {
	s := Snapshot{
		Relevant: []RelevantVuln{rel("web", "Deployment", "nginx", digestA, "CVE-1", "openssl")},
		Running:  []RunningContainer{{"app", "nginx", digestA, false}},
	}
	want := []Finding{{"app", "web", "Deployment", "nginx", digestA, "CVE-1", "unknown", false, false, false, false, 7, time.Time{}, ""}}
	if got := BuildFindings(s, nil, nil, nil, SLA{}); !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

var testSLA = SLA{Exploited: 48 * time.Hour, Critical: 168 * time.Hour, High: 336 * time.Hour, Other: 720 * time.Hour}

func TestDeadline(t *testing.T) {
	p := day(t, "2026-12-01")
	var none time.Time
	noExploited, noCritical := testSLA, testSLA
	noExploited.Exploited, noCritical.Critical = 0, 0
	for _, tc := range []struct {
		name              string
		severity          string
		published, listed time.Time
		sla               SLA
		want              time.Time
		term              string
	}{
		{"critical", "critical", p, none, testSLA, p.Add(168 * time.Hour), "critical"},
		{"high", "high", p, none, testSLA, p.Add(336 * time.Hour), "high"},
		{"medium", "medium", p, none, testSLA, p.Add(720 * time.Hour), "other"},
		{"low", "low", p, none, testSLA, p.Add(720 * time.Hour), "other"},
		{"unknown severity", "unknown", p, none, testSLA, p.Add(720 * time.Hour), "other"},
		{"listed a day later", "high", p, p.Add(24 * time.Hour), testSLA, p.Add(72 * time.Hour), "exploited"},
		// Already overdue on its severity: being listed gives no 48 new hours.
		{"listed after the term", "critical", p, p.Add(20 * 24 * time.Hour), testSLA, p.Add(168 * time.Hour), "critical"},
		{"listed, publication unknown", "high", none, p, testSLA, p.Add(48 * time.Hour), "exploited"},
		{"nothing known", "high", none, none, testSLA, none, ""},
		{"exploited term off", "critical", p, p, noExploited, p.Add(168 * time.Hour), "critical"},
		// A term that is off does not fall through to another one.
		{"critical term off", "critical", p, none, noCritical, none, ""},
		{"critical term off, listed", "critical", p, p, noCritical, p.Add(48 * time.Hour), "exploited"},
		{"no SLA", "critical", p, p, SLA{}, none, ""},
	} {
		if got, term := deadline(tc.severity, tc.published, tc.listed, tc.sla); !got.Equal(tc.want) || term != tc.term {
			t.Errorf("%s: got %v %q, want %v %q", tc.name, got, term, tc.want, tc.term)
		}
	}
}

func TestBuildFindingsDeadline(t *testing.T) {
	s := Snapshot{
		Relevant: []RelevantVuln{
			rel("web", "Deployment", "nginx", digestA, "CVE-1", "openssl"),
			rel("web", "Deployment", "nginx", digestA, "CVE-1", "libssl"),
			rel("web", "Deployment", "nginx", digestA, "GHSA-x", "net"),
			rel("web", "Deployment", "nginx", digestA, "CVE-3", "zlib"),
			rel("web", "Deployment", "nginx", digestA, "CVE-4", "curl"),
		},
		ImageVulns: []ImageVuln{
			vuln(digestA, "CVE-1", "high", "openssl", "not-fixed"),
			vuln(digestA, "CVE-1", "critical", "libssl", "fixed"), // the second package raises the severity
			vuln(digestA, "GHSA-x", "high", "net", "fixed"),
			vuln(digestA, "CVE-3", "critical", "zlib", "fixed"),
			vuln(digestA, "CVE-4", "medium", "curl", "fixed"),
		},
		Aliases: map[string]string{"GHSA-x": "CVE-9"},
		Running: []RunningContainer{{"app", "nginx", digestA, false}},
	}
	p := day(t, "2026-12-01")
	// CVE-3 has no publication date yet; CVE-4 has none either but is listed.
	published := map[string]time.Time{"CVE-1": p, "CVE-9": p.Add(24 * time.Hour)}
	listed := map[string]Exploited{"CVE-4": {Source: "cisa", Added: p}}
	type due struct {
		cve, sla string
		at       time.Time
	}
	want := []due{
		{"CVE-1", "critical", p.Add(168 * time.Hour)},
		{"CVE-3", "", time.Time{}},
		{"CVE-4", "exploited", p.Add(48 * time.Hour)},
		{"GHSA-x", "high", p.Add(15 * 24 * time.Hour)}, // the date of its CVE alias
	}
	var got []due
	for _, f := range BuildFindings(s, listed, nil, published, testSLA) {
		got = append(got, due{f.CVE, f.SLA, f.Due})
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got:\n%+v\nwant:\n%+v", got, want)
	}
	// Without terms, the default: no deadlines.
	for _, f := range BuildFindings(s, listed, nil, published, SLA{}) {
		if !f.Due.IsZero() || f.SLA != "" {
			t.Errorf("no SLA: %s has %v %q", f.CVE, f.Due, f.SLA)
		}
	}
}
