package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func day(t *testing.T, s string) time.Time {
	t.Helper()
	d, err := time.Parse(time.DateOnly, s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// The EPSS file starts with a comment line holding the model version and the score date, then a CSV header.
const epssCSV = "#model_version:v2025.03.14,score_date:2026-11-08T12:55:00Z\n" +
	"cve,epss,percentile\n" +
	"CVE-2024-1,0.12345,0.98765\n" +
	"CVE-2024-2,0.00042,0.10000\n"

func TestParseEPSS(t *testing.T) {
	f, err := parseEPSS(bytes.NewReader(gz(t, epssCSV)))
	if err != nil {
		t.Fatal(err)
	}
	m := f.Scores
	if len(m) != 2 || m["CVE-2024-1"] != (EPSS{0.12345, 0.98765}) || m["CVE-2024-2"] != (EPSS{0.00042, 0.1}) {
		t.Fatalf("got %+v", m)
	}
	if want := time.Date(2026, 11, 8, 12, 55, 0, 0, time.UTC); !f.Date.Equal(want) {
		t.Fatalf("Date = %v, want %v (score_date)", f.Date, want)
	}
}

func TestParseEPSSRejectsBadInput(t *testing.T) {
	if _, err := parseEPSS(strings.NewReader("not gzip")); err == nil {
		t.Error("plain text: want an error")
	}
	if _, err := parseEPSS(bytes.NewReader(gz(t, "#score_date:2026-11-08T12:55:00Z\ncve,epss,percentile\nCVE-2024-1,abc,0.5\n"))); err == nil {
		t.Error("unparsable score: want an error")
	}
	// Without its date the data's age is unknown, and the stale-data alert would stay silent.
	if _, err := parseEPSS(bytes.NewReader(gz(t, "cve,epss,percentile\nCVE-2024-1,0.1,0.5\n"))); err == nil {
		t.Error("no score_date: want an error")
	}
	if _, err := parseEPSS(bytes.NewReader(gz(t, "#only a comment\n"))); err == nil {
		t.Error("no scores: want an error, an empty feed must not wipe the previous one")
	}
}

const kevJSON = `{"catalogVersion":"2026.11.07","dateReleased":"2026-11-07T19:44:45.1797Z","vulnerabilities":[
 {"cveID":"CVE-2024-1","knownRansomwareCampaignUse":"Known","dateAdded":"2026-12-20"},
 {"cveID":"CVE-2024-3","knownRansomwareCampaignUse":"Unknown","dateAdded":"soon"}]}`

func TestParseKEV(t *testing.T) {
	f, err := parseKEV(strings.NewReader(kevJSON))
	if err != nil {
		t.Fatal(err)
	}
	m := f.Entries
	// A date that does not parse leaves the entry on the list, without a day.
	if len(m) != 2 || m["CVE-2024-1"] != (KEVEntry{"known", day(t, "2026-12-20")}) ||
		m["CVE-2024-3"] != (KEVEntry{Ransomware: "unknown"}) {
		t.Fatalf("got %+v", m)
	}
	if want := time.Date(2026, 11, 7, 19, 44, 45, 179700000, time.UTC); !f.Released.Equal(want) {
		t.Fatalf("Released = %v, want %v (dateReleased)", f.Released, want)
	}
	if _, err := parseKEV(strings.NewReader(`{"dateReleased":"2026-11-07T19:44:45Z","vulnerabilities":[]}`)); err == nil {
		t.Error("empty catalog: want an error, an empty feed must not wipe the previous one")
	}
	if _, err := parseKEV(strings.NewReader(`{"vulnerabilities":[{"cveID":"CVE-2024-1"}]}`)); err == nil {
		t.Error("no dateReleased: want an error")
	}
}

func TestFetchFeedErrorOnStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	if _, err := fetchFeed(context.Background(), srv.Client(), srv.URL, parseKEV); err == nil {
		t.Fatal("want an error on a 503")
	}
}

func TestNextFeedDelay(t *testing.T) {
	if d := nextFeedDelay(nil, 24*time.Hour); d != 24*time.Hour {
		t.Errorf("success: got %v, want the interval", d)
	}
	if d := nextFeedDelay(errors.New("boom"), 24*time.Hour); d != time.Hour {
		t.Errorf("failure: got %v, want a retry after an hour", d)
	}
	if d := nextFeedDelay(errors.New("boom"), 10*time.Minute); d != 10*time.Minute {
		t.Errorf("failure with a short interval: got %v, want the interval", d)
	}
}

const frameworksCSV = `frameworkName,ControlID,ControlName
NSA,C-0013,Non-root containers
AllControls,C-0013,Non-root containers
cis-v1.12.0,C-0057,"Privileged container, or not"
AllControls,C-0057,"Privileged container, or not"
`

func TestParseFrameworks(t *testing.T) {
	f, err := parseFrameworks(strings.NewReader(frameworksCSV))
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Frameworks["C-0013"]; !slices.Equal(got, []string{"AllControls", "NSA"}) {
		t.Errorf("Frameworks[C-0013] = %v, want [AllControls NSA]", got)
	}
	if got := f.Frameworks["C-0057"]; !slices.Equal(got, []string{"AllControls", "cis-v1.12.0"}) {
		t.Errorf("Frameworks[C-0057] = %v, want [AllControls cis-v1.12.0]", got)
	}
	if f.Names["C-0013"] != "Non-root containers" || f.Names["C-0057"] != "Privileged container, or not" {
		t.Errorf("Names = %v", f.Names)
	}
	if _, err := parseFrameworks(strings.NewReader("cve,epss,percentile\nCVE-1,0.1,0.2\n")); err == nil {
		t.Error("wrong header: want an error")
	}
	if _, err := parseFrameworks(strings.NewReader("")); err == nil {
		t.Error("empty body: want an error, an empty feed must not wipe the previous one")
	}
	if _, err := parseFrameworks(strings.NewReader("frameworkName,ControlID,ControlName\n")); err == nil {
		t.Error("header only: want an error, an empty feed must not wipe the previous one")
	}
}

const sectionsJSON = `[
 {"name": "AllControls", "controls": [{"controlID": "C-0001", "rules": []}]},
 {"name": "cis-v1.12.0", "controls": [{"controlID": "C-0001"}], "subSections": {
  "10": {"id": "10", "name": "Ten", "controlsIDs": ["C-0100"]},
  "4": {"id": "4", "name": "Worker Nodes", "subSections": {
    "1": {"id": "4.1", "name": "Config files", "controlsIDs": ["C-0130", "C-0129"]},
    "2": {"id": "4.2", "name": "Kubelet", "controlsIDs": ["C-0130", "C-0131"]}}},
  "2": {"id": "2", "name": "etcd", "controlsIDs": ["C-0200"]}}}
]`

func TestParseSections(t *testing.T) {
	f, err := parseSections(strings.NewReader(sectionsJSON))
	if err != nil {
		t.Fatal(err)
	}
	want := []Section{
		{"cis-v1.12.0", "2", "etcd", []string{"C-0200"}},
		{"cis-v1.12.0", "4", "Worker Nodes", []string{"C-0129", "C-0130", "C-0131"}},
		{"cis-v1.12.0", "10", "Ten", []string{"C-0100"}},
	}
	if !reflect.DeepEqual(f.Sections, want) {
		t.Errorf("Sections = %v, want %v", f.Sections, want)
	}
	for name, body := range map[string]string{"empty array": "[]", "invalid JSON": "{", "no subSections": `[{"name":"NSA"}]`} {
		if _, err := parseSections(strings.NewReader(body)); err == nil {
			t.Errorf("%s: want an error, an empty feed must not wipe the previous one", name)
		}
	}
}

func TestParseEUVD(t *testing.T) {
	f, err := os.Open("testdata/euvd-kev.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := parseEUVD(f)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]EUVDEntry{ // the entry without a cveId is skipped
		"CVE-2021-22555":  {"EUVD-2021-9696", true, false, day(t, "2025-10-06")},
		"CVE-2023-3519":   {"EUVD-2023-44176", true, true, day(t, "2023-07-19")},
		"CVE-2025-25231":  {"EUVD-2025-24160", false, true, day(t, "2025-09-09")},
		"CVE-2026-149358": {"", true, false, day(t, "2026-12-29")},
		// A source that does not exist yet: on ENISA's list.
		"CVE-2026-0001": {"EUVD-2026-1", false, true, day(t, "2026-12-01")},
	}
	if !maps.Equal(got.Entries, want) {
		t.Fatalf("got %+v, want %+v", got.Entries, want)
	}
}

// A broken download must be an error, so the previous list stays.
func TestParseEUVDRejectsBrokenDocuments(t *testing.T) {
	for _, doc := range []string{`[]`, `{"message":"unavailable"}`, `<html>`, `[{"euvdId":"EUVD-1"}]`} {
		if _, err := parseEUVD(strings.NewReader(doc)); err == nil {
			t.Errorf("parseEUVD(%s): no error", doc)
		}
	}
}

func TestMergeExploited(t *testing.T) {
	kev := map[string]KEVEntry{
		"CVE-1": {Ransomware: "known"}, "CVE-2": {Ransomware: "unknown"}, "CVE-3": {Ransomware: "known"},
		"CVE-6": {Ransomware: "unknown"},
		"CVE-7": {"known", day(t, "2026-12-18")},
		"CVE-9": {Ransomware: "unknown"},
	}
	euvd := map[string]EUVDEntry{
		"CVE-2": {ID: "EUVD-2", CISA: true},
		"CVE-3": {ID: "EUVD-3", CISA: true, ENISA: true},
		"CVE-4": {ID: "EUVD-4", ENISA: true},
		"CVE-5": {CISA: true},                // EUVD says CISA, the CISA feed does not have it
		"CVE-6": {ID: "EUVD-6", ENISA: true}, // in the CISA feed, EUVD does not say so
		"CVE-7": {"EUVD-7", true, false, day(t, "2026-12-02")},
		"CVE-8": {"EUVD-8", false, true, day(t, "2026-11-01")},
		"CVE-9": {"", true, false, day(t, "2026-10-01")},
	}
	want := map[string]Exploited{
		"CVE-1": {Source: "cisa", Ransomware: "known"},
		"CVE-2": {Source: "cisa", EUVD: "EUVD-2", Ransomware: "unknown"},
		"CVE-3": {Source: "cisa,enisa", EUVD: "EUVD-3", Ransomware: "known"},
		"CVE-4": {Source: "enisa", EUVD: "EUVD-4", Ransomware: "unknown"},
		"CVE-5": {Source: "cisa", Ransomware: "unknown"},
		"CVE-6": {Source: "cisa,enisa", EUVD: "EUVD-6", Ransomware: "unknown"},
		// The two lists name different days: the earliest.
		"CVE-7": {"cisa", "EUVD-7", "known", day(t, "2026-12-02")},
		"CVE-8": {"enisa", "EUVD-8", "unknown", day(t, "2026-11-01")},
		// One day missing: the other one, not the zero time.
		"CVE-9": {"cisa", "", "unknown", day(t, "2026-10-01")},
	}
	if got := mergeExploited(kev, euvd); !maps.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	// One feed off or not downloaded yet: what is known.
	if got := mergeExploited(kev, nil); got["CVE-3"] != (Exploited{Source: "cisa", Ransomware: "known"}) || len(got) != 6 {
		t.Fatalf("without EUVD: %+v", got)
	}
	if got := mergeExploited(nil, euvd); got["CVE-3"] != (Exploited{Source: "cisa,enisa", EUVD: "EUVD-3", Ransomware: "unknown"}) ||
		len(got) != 8 {
		t.Fatalf("without CISA: %+v", got)
	}
	if got := mergeExploited(nil, nil); len(got) != 0 {
		t.Fatalf("without feeds: %+v", got)
	}
}
