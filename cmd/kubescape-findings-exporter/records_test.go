package main

import (
	"reflect"
	"testing"
	"time"
)

func TestBuildRecords(t *testing.T) {
	due := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	pub := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	s := Snapshot{
		Images: []ImageInfo{{"registry.example/web", digestA, "1.4"}},
		Relevant: []RelevantVuln{
			rel("web", "Deployment", "nginx", digestA, "CVE-1", "openssl"),
			rel("web", "Deployment", "nginx", digestA, "CVE-1", "libssl"),
			rel("web", "Deployment", "nginx", digestB, "CVE-1", "openssl"), // rollout: both digests run
			rel("web", "Deployment", "nginx", digestA, "GHSA-x", "net"),
		},
		ImageVulns: []ImageVuln{
			{"img", digestA, "1", "CVE-1", "high", "openssl", "1.0", "", "not-fixed"},
			{"img", digestA, "1", "CVE-1", "critical", "libssl", "1.0", "1.2", "fixed"},
			{"img", digestB, "1", "CVE-1", "high", "openssl", "1.0", "", "not-fixed"},
		},
		Aliases: map[string]string{"GHSA-x": "CVE-9"},
	}
	findings := []Finding{
		{Namespace: "app", Workload: "web", Kind: "Deployment", Container: "nginx", Digest: digestB, CVE: "CVE-1",
			Severity: "high", Priority: 7, Due: due.Add(time.Hour), SLA: "high"},
		{Namespace: "app", Workload: "web", Kind: "Deployment", Container: "nginx", Digest: digestA, CVE: "CVE-1",
			Severity: "critical", Priority: 2, Exposed: true, Due: due, SLA: "critical"},
		{Namespace: "app", Workload: "web", Kind: "Deployment", Container: "nginx", Digest: digestA, CVE: "GHSA-x",
			Severity: "medium", Priority: 3, KEV: true},
	}
	exploited := map[string]Exploited{"CVE-9": {Source: "cisa,enisa", EUVD: "EUVD-1", Ransomware: "known"}}
	epss := map[string]EPSS{"CVE-9": {Score: 0.42}}

	got := BuildRecords(findings, s, exploited, epss, map[string]time.Time{"CVE-9": pub})
	want := []Record{
		// Two digests are one finding with the worst of both, and the earliest deadline.
		{Namespace: "app", Kind: "Deployment", Workload: "web", Container: "nginx", CVE: "CVE-1", Severity: "critical",
			Priority: 2, Exposed: true, EPSS: -1, Due: due, SLA: "critical", Image: "registry.example/web", Tag: "1.4",
			Digests:  []string{digestA, digestB},
			Packages: []Package{{"libssl", "1.0", "1.2"}, {"openssl", "1.0", ""}}},
		// The feeds and the publication date are found through the alias.
		{Namespace: "app", Kind: "Deployment", Workload: "web", Container: "nginx", CVE: "GHSA-x", Severity: "medium",
			Priority: 3, KEV: true, KEVSource: "cisa,enisa", EUVD: "EUVD-1", Ransomware: "known", EPSS: 0.42,
			Published: pub, Image: "registry.example/web", Tag: "1.4", Digests: []string{digestA},
			Packages: []Package{{"net", "1.0", ""}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%+v\nwant\n%+v", got, want)
	}
}

func TestBuildRecordsWithoutImage(t *testing.T) {
	got := BuildRecords([]Finding{{Namespace: "app", Workload: "web", Kind: "Deployment", Container: "c",
		Digest: digestA, CVE: "CVE-1", Severity: "unknown", Priority: 7}}, Snapshot{}, nil, nil, nil)
	if len(got) != 1 || got[0].Image != "" || got[0].Tag != "" || len(got[0].Packages) != 0 || got[0].EPSS != -1 {
		t.Errorf("got %+v", got)
	}
}

func TestRecordSignature(t *testing.T) {
	base := Record{CVE: "CVE-1", Severity: "high", Priority: 7, Digests: []string{digestA},
		Packages: []Package{{"openssl", "1.0", ""}}}
	changes := map[string]func(*Record){
		"priority":      func(r *Record) { r.Priority = 3 },
		"severity":      func(r *Record) { r.Severity = "critical" },
		"kev":           func(r *Record) { r.KEV = true },
		"kev source":    func(r *Record) { r.KEVSource = "cisa" },
		"exposed":       func(r *Record) { r.Exposed = true },
		"digest":        func(r *Record) { r.Digests = []string{digestB} },
		"version":       func(r *Record) { r.Packages = []Package{{"openssl", "1.1", ""}} },
		"fixed version": func(r *Record) { r.Packages = []Package{{"openssl", "1.0", "1.2"}} },
	}
	for name, change := range changes {
		r := base
		if change(&r); r.signature() == base.signature() {
			t.Errorf("%s: the signature did not change", name)
		}
	}
	same := base
	same.EPSS, same.Ransomware, same.EUVD, same.SLA = 0.9, "known", "EUVD-1", "high"
	same.Published, same.Due = time.Now(), time.Now()
	if same.signature() != base.signature() {
		t.Error("the EPSS score, ransomware, EUVD ID or a date changed the signature")
	}
}
