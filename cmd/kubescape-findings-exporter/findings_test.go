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

// z is no deadline and no start: the findings of a test without SLA terms.
var z time.Time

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
		{"app", "db", "StatefulSet", "nginx", digestA, "CVE-1", "high", false, false, false, true, 4, z, z, ""},
		{"app", "web", "Deployment", "nginx", digestA, "CVE-1", "critical", true, false, true, true, 2, z, z, ""},
		{"app", "web", "Deployment", "nginx", digestA, "CVE-3", "unknown", false, false, true, false, 7, z, z, ""},
		{"app", "web", "Deployment", "nginx", digestA, "GHSA-x", "medium", true, true, true, false, 1, z, z, ""},
		{"app", "web", "Deployment", "nginx", digestB, "CVE-1", "high", false, false, true, true, 4, z, z, ""},
	}
	if got := BuildFindings(s, kev, epss, Dates{}, SLA{}); !slices.Equal(got, want) {
		t.Fatalf("got:\n%+v\nwant:\n%+v", got, want)
	}
}

// No feed downloaded yet, or the feeds are switched off: findings without exploit data, not none.
func TestBuildFindingsWithoutFeeds(t *testing.T) {
	s := Snapshot{
		Relevant: []RelevantVuln{rel("web", "Deployment", "nginx", digestA, "CVE-1", "openssl")},
		Running:  []RunningContainer{{"app", "nginx", digestA, false}},
	}
	want := []Finding{{"app", "web", "Deployment", "nginx", digestA, "CVE-1", "unknown", false, false, false, false, 7, z, z, ""}}
	if got := BuildFindings(s, nil, nil, Dates{}, SLA{}); !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// testSLA counts from publication, as the tests that predate --sla-from expect.
var testSLA = SLA{Exploited: 48 * time.Hour, Critical: 168 * time.Hour, High: 336 * time.Hour, Other: 720 * time.Hour,
	From: fromPublished}

func TestDeadline(t *testing.T) {
	p := day(t, "2026-12-01")
	var none time.Time
	noExploited, noCritical, fix, seen := testSLA, testSLA, testSLA, testSLA
	noExploited.Exploited, noCritical.Critical, fix.From, seen.From = 0, 0, fromFix, fromSeen
	d := 24 * time.Hour
	for _, tc := range []struct {
		name          string
		severity      string
		start, listed time.Time
		sla           SLA
		want          time.Time
		term          string
		from          time.Time
	}{
		{"fix: critical from the fix", "critical", p, none, fix, p.Add(7 * d), "critical", p},
		{"fix: no fix, no deadline", "critical", none, none, fix, none, "", none},
		{"fix: listed before the fix counts from the fix", "high", p, p.Add(-2 * d), fix, p.Add(2 * d), "exploited", p},
		{"fix: listed after the fix counts from the listing", "high", p, p.Add(d), fix, p.Add(3 * d), "exploited",
			p.Add(d)},
		{"fix: listed, no fix, no deadline", "high", none, p, fix, none, "", none},
		{"seen: as fix, from the first sighting", "medium", p, none, seen, p.Add(30 * d), "other", p},
		{"zero From counts as fix", "high", none, p, SLA{Exploited: 2 * d}, none, "", none},
		{"critical", "critical", p, none, testSLA, p.Add(168 * time.Hour), "critical", p},
		{"high", "high", p, none, testSLA, p.Add(336 * time.Hour), "high", p},
		{"medium", "medium", p, none, testSLA, p.Add(720 * time.Hour), "other", p},
		{"low", "low", p, none, testSLA, p.Add(720 * time.Hour), "other", p},
		{"unknown severity", "unknown", p, none, testSLA, p.Add(720 * time.Hour), "other", p},
		{"listed a day later", "high", p, p.Add(d), testSLA, p.Add(72 * time.Hour), "exploited", p.Add(d)},
		// Already overdue on its severity: being listed gives no 48 new hours.
		{"listed after the term", "critical", p, p.Add(20 * d), testSLA, p.Add(168 * time.Hour), "critical", p},
		{"listed, publication unknown", "high", none, p, testSLA, p.Add(48 * time.Hour), "exploited", p},
		{"nothing known", "high", none, none, testSLA, none, "", none},
		{"exploited term off", "critical", p, p, noExploited, p.Add(168 * time.Hour), "critical", p},
		// A term that is off does not fall through to another one.
		{"critical term off", "critical", p, none, noCritical, none, "", none},
		{"critical term off, listed", "critical", p, p, noCritical, p.Add(48 * time.Hour), "exploited", p},
		{"no SLA", "critical", p, p, SLA{}, none, "", none},
	} {
		got, from, term := deadline(tc.severity, tc.start, tc.listed, tc.sla)
		if !got.Equal(tc.want) || term != tc.term || !from.Equal(tc.from) {
			t.Errorf("%s: got %v %q from %v, want %v %q from %v", tc.name, got, term, from, tc.want, tc.term, tc.from)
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
	dues := func(d Dates, sla SLA) (got []due) {
		for _, f := range BuildFindings(s, listed, nil, d, sla) {
			got = append(got, due{f.CVE, f.SLA, f.Due})
		}
		return got
	}
	if got := dues(Dates{Published: published}, testSLA); !slices.Equal(got, want) {
		t.Fatalf("got:\n%+v\nwant:\n%+v", got, want)
	}
	// Without terms, the default: no deadlines.
	for _, f := range BuildFindings(s, listed, nil, Dates{Published: published}, SLA{}) {
		if !f.Due.IsZero() || f.SLA != "" {
			t.Errorf("no SLA: %s has %v %q", f.CVE, f.Due, f.SLA)
		}
	}

	// From the fix: the date per CVE counts only for a finding that has a fix itself. CVE-1 is fixable through its
	// second package, GHSA-x reads the date of its alias, CVE-3 has a fix but no date yet, CVE-4 is listed and gets
	// the exploited term from its fix, CVE-5 has a date from another image and no fix here.
	s.Relevant = append(s.Relevant, rel("web", "Deployment", "nginx", digestA, "CVE-5", "tar"))
	s.ImageVulns = append(s.ImageVulns, vuln(digestA, "CVE-5", "critical", "tar", "not-fixed"))
	fix, seen := testSLA, testSLA
	fix.From, seen.From = fromFix, fromSeen
	dates := Dates{
		FixSeen: map[string]time.Time{"CVE-1": p, "CVE-9": p, "CVE-4": p.Add(24 * time.Hour), "CVE-5": p},
		Seen:    map[string]Seen{"app/Deployment/web/nginx/CVE-3": {First: p}},
	}
	want = []due{
		{"CVE-1", "critical", p.Add(168 * time.Hour)},
		{"CVE-3", "", time.Time{}},
		{"CVE-4", "exploited", p.Add(72 * time.Hour)},
		{"CVE-5", "", time.Time{}},
		{"GHSA-x", "high", p.Add(336 * time.Hour)},
	}
	if got := dues(dates, fix); !slices.Equal(got, want) {
		t.Fatalf("from the fix, got:\n%+v\nwant:\n%+v", got, want)
	}
	// From the first sighting: only CVE-3 has one.
	want = []due{{"CVE-1", "", time.Time{}}, {"CVE-3", "critical", p.Add(168 * time.Hour)}, {"CVE-4", "", time.Time{}},
		{"CVE-5", "", time.Time{}}, {"GHSA-x", "", time.Time{}}}
	if got := dues(dates, seen); !slices.Equal(got, want) {
		t.Fatalf("from the first sighting, got:\n%+v\nwant:\n%+v", got, want)
	}
}
