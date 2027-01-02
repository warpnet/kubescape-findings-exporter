package main

import (
	"cmp"
	"time"
)

// epssHigh is the EPSS score from which a CVE counts as likely to be exploited: the threshold of the
// VulnerabilityRelevantHighEPSS alert, which selects on the epss_high label.
const epssHigh = 0.1

// Finding is one loaded CVE in a running container of a Deployment, StatefulSet or DaemonSet, with what decides its
// urgency. The alerts select on these fields, so there is one definition of them, here.
type Finding struct {
	Namespace, Workload, Kind, Container, Digest, CVE, Severity string
	Fixable, KEV, Exposed, EPSSHigh                             bool
	Priority                                                    int
	// Due is when the finding should be gone by, SLA the term that set it and From the moment that term counts from;
	// zero and empty when no term applies or that moment is not known.
	Due, From time.Time
	SLA       string
}

// SLA is how long a finding may stay open, per term; zero switches a term off. Every organisation has its own terms,
// so all are off unless set.
//
// From is the moment a term counts from. A deadline should measure what the operator of the cluster can act on, so
// the default is the fix: a CVE without one has nothing to do yet.
type SLA struct {
	Exploited, Critical, High, Other time.Duration
	From                             string // fromFix (also when empty), fromSeen or fromPublished
}

const (
	fromFix       = "fix"       // this exporter first saw a fix for the CVE; a finding without one has no deadline
	fromSeen      = "seen"      // this exporter first saw the finding on the cluster
	fromPublished = "published" // the day the CVE was published
)

// deadline is when a finding should be gone by, the moment that was counted from and the term that says so. The
// severity terms count from start, the moment sla.From names. The exploited term counts from the later of start and
// the day a catalog listed the CVE: the listing is what makes it urgent, and before start there was nothing to act
// on. With fromPublished it counts from the listing alone: 48 hours after publication would be over before most
// CVEs are listed. The earliest of the two wins, so a CVE that is already overdue does not get new time when it is
// listed. A zero time means no deadline: unknown is not overdue.
func deadline(severity string, start, listed time.Time, sla SLA) (due, from time.Time, name string) {
	term, name := sla.Other, "other"
	switch severity {
	case "critical":
		term, name = sla.Critical, "critical"
	case "high":
		term, name = sla.High, "high"
	}
	if term > 0 && !start.IsZero() {
		due, from = start.Add(term), start
	} else {
		name = ""
	}
	if sla.From != fromPublished {
		if start.IsZero() {
			return due, from, name
		}
		if !listed.IsZero() && listed.Before(start) {
			listed = start
		}
	}
	if sla.Exploited > 0 && !listed.IsZero() {
		if d := listed.Add(sla.Exploited); due.IsZero() || d.Before(due) {
			due, from, name = d, listed, "exploited"
		}
	}
	return due, from, name
}

// seenKey names a finding in Dates.Seen. Without the digest: a new image that still has the CVE keeps its clock.
func seenKey(f Finding) string {
	return f.Namespace + "/" + f.Kind + "/" + f.Workload + "/" + f.Container + "/" + f.CVE
}

// priority is the first tier that matches, in the order the dashboard sorts by. It is for sorting only: the alerts
// select on the other fields, because a CVE has one priority but can match several alerts.
func priority(f Finding) int {
	critical := f.Severity == "critical"
	switch {
	case f.KEV && f.Exposed:
		return 1
	case critical && f.Exposed:
		return 2
	case f.KEV:
		return 3
	case f.EPSSHigh:
		return 4
	case critical && f.Fixable:
		return 5
	case critical:
		return 6
	}
	return 7
}

// findingKinds are the workload kinds that get findings, as the alerts always did: a Job gets a new name every run,
// so each run would read as a new and then a resolved workload.
var findingKinds = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true}

// BuildFindings joins the snapshot with the KEV and EPSS feeds and the remembered dates; each may be nil. Sorted.
func BuildFindings(s Snapshot, exploited map[string]Exploited, epss map[string]EPSS, dates Dates, sla SLA) []Finding {
	type running struct{ namespace, container, digest string }
	runs := map[running]bool{}
	for _, r := range s.Running {
		// An init container ran at start: nothing of its image is loaded now.
		if !r.Init {
			runs[running{r.Namespace, r.Container, r.Digest}] = true
		}
	}
	vulns := map[vulnKey]ImageVuln{}
	for _, v := range s.ImageVulns {
		vulns[vulnKey{v.Digest, v.CVE, v.Package, v.Version}] = v
	}
	// On namespace and workload only, as the alerts joined it: the exposure derives its kind from the owner chain,
	// the relevant series takes it from Kubescape's label.
	exposed := map[string]bool{}
	for _, e := range s.Exposures {
		exposed[key(e.Namespace, e.Workload)] = true
	}

	type id struct{ namespace, workload, kind, container, digest, cve string }
	found := map[id]*Finding{}
	rank := map[id]int{}
	for _, r := range s.Relevant {
		if !findingKinds[r.Kind] || !runs[running{r.Namespace, r.Container, r.Digest}] {
			continue
		}
		k := id{r.Namespace, r.Workload, r.Kind, r.Container, r.Digest, r.CVE}
		f := found[k]
		if f == nil {
			// The feeds are keyed by CVE: a GHSA or GO ID is looked up through its alias, and keeps its own ID.
			cve := cmp.Or(s.Aliases[r.CVE], r.CVE)
			_, onKEV := exploited[cve]
			e, scored := epss[cve]
			f = &Finding{Namespace: r.Namespace, Workload: r.Workload, Kind: r.Kind, Container: r.Container,
				Digest: r.Digest, CVE: r.CVE, Severity: "unknown", KEV: onKEV,
				Exposed: exposed[key(r.Namespace, r.Workload)], EPSSHigh: scored && e.Score >= epssHigh}
			found[k] = f
		}
		// Several packages with one CVE are one finding: the highest severity, fixable when any has a fix. Without
		// an image series (the image manifest is missing) the severity stays unknown.
		if v, ok := vulns[vulnKey{r.Digest, r.CVE, r.Package, r.Version}]; ok {
			if n := severityRank(v.Severity); n > rank[k] {
				rank[k], f.Severity = n, v.Severity
			}
			f.Fixable = f.Fixable || v.FixState == "fixed"
		}
	}

	out := make([]Finding, 0, len(found))
	for _, f := range found {
		f.Priority = priority(*f)
		// After the loop above: the term depends on the severity, which the last package may have raised.
		cve := cmp.Or(s.Aliases[f.CVE], f.CVE)
		var start time.Time
		switch sla.From {
		case fromPublished:
			start = dates.Published[cve]
		case fromSeen:
			start = dates.Seen[seenKey(*f)].First
		default:
			// The date is per CVE: another image may have a fix where this one has none.
			if f.Fixable {
				start = dates.FixSeen[cve]
			}
		}
		f.Due, f.From, f.SLA = deadline(f.Severity, start, exploited[cve].Added, sla)
		out = append(out, *f)
	}
	sortBy(out, func(f Finding) []string {
		return []string{f.Namespace, f.Workload, f.Kind, f.Container, f.Digest, f.CVE}
	})
	return out
}
