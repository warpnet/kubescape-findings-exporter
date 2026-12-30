package main

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Package is one package version a finding's CVE is in; FixedVersion is empty without a fix.
type Package struct{ Name, Version, FixedVersion string }

// Record is one finding as the findings log reports it: the Finding of every digest a container runs, as one. Its
// identity is the namespace, kind, workload, container and CVE; the digests and packages are properties, so a rollout
// changes a finding instead of resolving one and opening another.
type Record struct {
	Namespace, Kind, Workload, Container, CVE string
	Severity                                  string
	Priority                                  int
	KEV, Exposed                              bool
	KEVSource, EUVD, Ransomware               string
	EPSS                                      float64 // -1 without a score
	// Published and Due are zero when not known; Due is the earliest deadline of the digests, SLA the term that set it.
	Published, Due time.Time
	SLA            string
	Image, Tag     string // of the first digest
	Digests        []string
	Packages       []Package
}

func (r Record) key() string {
	return strings.Join([]string{r.Namespace, r.Kind, r.Workload, r.Container, r.CVE}, "|")
}

// signature holds what makes a finding "changed". Not the EPSS score, which moves every day (crossing the threshold
// moves the priority), and not the dates: one that arrives later is not news. Compared, never parsed.
func (r Record) signature() string {
	return fmt.Sprint(r.Priority, r.Severity, r.KEV, r.KEVSource, r.Exposed, r.Digests, r.Packages)
}

// BuildRecords merges the findings per identity and adds what a reader outside Prometheus needs with them: the
// packages, the image and the details of the feeds. Sorted by key.
func BuildRecords(findings []Finding, s Snapshot, exploited map[string]Exploited, epss map[string]EPSS,
	published map[string]time.Time) []Record {
	vulns := map[vulnKey]ImageVuln{}
	for _, v := range s.ImageVulns {
		vulns[vulnKey{v.Digest, v.CVE, v.Package, v.Version}] = v
	}
	type loaded struct{ namespace, workload, kind, container, digest, cve string }
	packages := map[loaded][]Package{}
	for _, r := range s.Relevant {
		p := Package{Name: r.Package, Version: r.Version}
		if v := vulns[vulnKey{r.Digest, r.CVE, r.Package, r.Version}]; v.FixState == "fixed" {
			p.FixedVersion = v.FixedVersion
		}
		k := loaded{r.Namespace, r.Workload, r.Kind, r.Container, r.Digest, r.CVE}
		packages[k] = append(packages[k], p)
	}
	images := map[string]ImageInfo{}
	for _, i := range s.Images {
		images[i.Digest] = i
	}

	records := map[string]*Record{}
	for _, f := range findings {
		n := Record{Namespace: f.Namespace, Kind: f.Kind, Workload: f.Workload, Container: f.Container, CVE: f.CVE}
		r := records[n.key()]
		if r == nil {
			// The feeds are keyed by CVE: a GHSA or GO ID is looked up through its alias, as BuildFindings does.
			cve := cmp.Or(s.Aliases[f.CVE], f.CVE)
			e := exploited[cve]
			n.Severity, n.Priority, n.EPSS = f.Severity, f.Priority, -1
			n.KEVSource, n.EUVD, n.Ransomware, n.Published = e.Source, e.EUVD, e.Ransomware, published[cve]
			if score, ok := epss[cve]; ok {
				n.EPSS = score.Score
			}
			r = &n
			records[n.key()] = r
		}
		// Two digests during a rollout: the worst of both counts.
		if severityRank(f.Severity) > severityRank(r.Severity) {
			r.Severity = f.Severity
		}
		r.Priority = min(r.Priority, f.Priority)
		r.KEV, r.Exposed = r.KEV || f.KEV, r.Exposed || f.Exposed
		if !f.Due.IsZero() && (r.Due.IsZero() || f.Due.Before(r.Due)) {
			r.Due, r.SLA = f.Due, f.SLA
		}
		r.Digests = append(r.Digests, f.Digest)
		r.Packages = append(r.Packages, packages[loaded{f.Namespace, f.Workload, f.Kind, f.Container, f.Digest, f.CVE}]...)
	}

	out := make([]Record, 0, len(records))
	for _, r := range records {
		slices.Sort(r.Digests)
		r.Digests = slices.Compact(r.Digests)
		sortBy(r.Packages, func(p Package) []string { return []string{p.Name, p.Version, p.FixedVersion} })
		r.Packages = slices.Compact(r.Packages)
		r.Image, r.Tag = images[r.Digests[0]].Image, images[r.Digests[0]].Tag
		out = append(out, *r)
	}
	sortBy(out, func(r Record) []string { return []string{r.key()} })
	return out
}
