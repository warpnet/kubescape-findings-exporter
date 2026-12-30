package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	descNameRE   = regexp.MustCompile(`fqName: "([^"]+)"`)
	recordRE     = regexp.MustCompile(`(?m)^\s*- record: (\S+)`)
	kubescapeRE  = regexp.MustCompile(`kubescape[_:][a-zA-Z0-9_:]+`)
	dashboardDir = "../../dashboards"
)

// Every exporter series and recording rule a dashboard queries must exist: a dashboard on a renamed or removed
// series shows empty panels without an error. Names only; a changed label is caught by the query tests in
// dashboards/generator/tests.
func TestDashboardsQueryKnownSeries(t *testing.T) {
	known := map[string]bool{}
	descs := make(chan *prometheus.Desc, 100)
	NewCollector(SLA{}, Dates{}, false).Describe(descs)
	close(descs)
	for d := range descs {
		known[descNameRE.FindStringSubmatch(d.String())[1]] = true
	}
	rules, err := os.ReadFile("../../chart/files/rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range recordRE.FindAllSubmatch(rules, -1) {
		known[string(m[1])] = true
	}

	files, err := filepath.Glob(dashboardDir + "/*.json")
	if err != nil || len(files) != 2 {
		t.Fatalf("want the two dashboards, got %v (%v)", files, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		missing := map[string]bool{}
		for _, name := range kubescapeRE.FindAllString(string(b), -1) {
			if !known[name] && !missing[name] {
				missing[name] = true
				t.Errorf("%s queries %s: not an exporter series or a recording rule", filepath.Base(f), name)
			}
		}
	}
}
