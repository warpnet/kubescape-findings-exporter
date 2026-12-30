package main

import "cmp"

// epssHigh is the EPSS score from which a CVE counts as likely to be exploited: the threshold of the
// VulnerabilityRelevantHighEPSS alert, which selects on the epss_high label.
const epssHigh = 0.1

// Finding is one loaded CVE in a running container of a Deployment, StatefulSet or DaemonSet, with what decides its
// urgency. The alerts select on these fields, so there is one definition of them, here.
type Finding struct {
	Namespace, Workload, Kind, Container, Digest, CVE, Severity string
	Fixable, KEV, Exposed, EPSSHigh                             bool
	Priority                                                    int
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

// BuildFindings joins the snapshot with the KEV and EPSS feeds; either feed may be nil. Sorted.
func BuildFindings(s Snapshot, exploited map[string]Exploited, epss map[string]EPSS) []Finding {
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
		out = append(out, *f)
	}
	sortBy(out, func(f Finding) []string {
		return []string{f.Namespace, f.Workload, f.Kind, f.Container, f.Digest, f.CVE}
	})
	return out
}
