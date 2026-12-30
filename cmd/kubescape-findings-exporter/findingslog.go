package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// Event is one line of the findings log. The JSON names are an interface someone parses: add a field, never rename
// one. They follow the Elastic Common Schema where it has a name; the rest are flat extras. No key is both a value and
// a prefix of another ("kev" next to "kev.source"): a parser that expands the dots into objects could not hold both.
type Event struct {
	Timestamp string   `json:"@timestamp"`
	Kind      string   `json:"event.kind"`
	Action    string   `json:"event.action"`
	Dataset   string   `json:"event.dataset"`
	CVE       string   `json:"vulnerability.id"`
	Severity  string   `json:"vulnerability.severity"`
	Published string   `json:"vulnerability.published,omitempty"`
	Scanner   string   `json:"vulnerability.scanner.vendor"`
	Cluster   string   `json:"orchestrator.cluster.name"`
	Namespace string   `json:"orchestrator.namespace"`
	OwnerKind string   `json:"orchestrator.resource.type"`
	Workload  string   `json:"orchestrator.resource.name"`
	Container string   `json:"container.name"`
	Image     string   `json:"container.image.name,omitempty"`
	Tag       string   `json:"container.image.tag,omitempty"`
	Digests   []string `json:"container.image.hash.all"`
	Package   string   `json:"package.name,omitempty"`
	Version   string   `json:"package.version,omitempty"`
	Fixed     string   `json:"package.fixed_version,omitempty"`
	Priority  int      `json:"priority"`
	KEV       bool     `json:"kev.listed"`
	KEVSource string   `json:"kev.source,omitempty"`
	EUVD      string   `json:"euvd.id,omitempty"`
	Ransom    string   `json:"ransomware,omitempty"`
	Exposed   bool     `json:"exposed"`
	EPSS      *float64 `json:"epss.score,omitempty"`
	Due       string   `json:"due,omitempty"`
	SLA       string   `json:"sla,omitempty"`
	FirstSeen string   `json:"first_seen"`
	LastSeen  string   `json:"last_seen,omitempty"` // on resolved only: the line itself comes resolveAfter later
	Round     string   `json:"round"`
}

// Tracked is a finding the log has reported as open, with when this exporter first and last saw it. Gone is the first
// round that missed it, zero while it is there.
type Tracked struct {
	Record                    Record
	FirstSeen, LastSeen, Gone time.Time
}

// State is what a restart must not lose: without it nothing is resolved for what went away meanwhile.
type State struct {
	Findings map[string]Tracked `json:"findings"`
}

// Tracker remembers the findings of the last successful refresh and says what a new one changes. Not safe for
// concurrent use: one loop owns it.
type Tracker struct {
	cluster                        string
	resolveAfter, snapshotInterval time.Duration
	st                             State
	lastSnapshot                   time.Time
	// quiet: nothing known from before, so the first round is the baseline. Every finding is in its snapshot; an
	// opened event for each would report a start as news.
	quiet bool
}

// NewTracker starts from st; a zero State is a fresh start.
func NewTracker(cluster string, resolveAfter, snapshotInterval time.Duration, st State) *Tracker {
	if st.Findings == nil {
		st.Findings = map[string]Tracked{}
	}
	return &Tracker{cluster: cluster, resolveAfter: resolveAfter, snapshotInterval: snapshotInterval, st: st,
		quiet: len(st.Findings) == 0}
}

// State returns what to save; it is the tracker's own, to encode before the next Round.
func (t *Tracker) State() State { return t.st }

// Round takes the records of one successful refresh and returns the lines to write: resolved, changed and opened
// findings, each sorted by key, then every tracked finding when a snapshot is due (at start and every interval).
// resolved waits until a finding has been gone for resolveAfter: after an image rollout it is absent until Kubescape
// knows what the new image loads, and that is not a fix.
func (t *Tracker) Round(records []Record, now time.Time) []Event {
	var resolved, changed, opened []Event
	present := map[string]bool{}
	for _, r := range records {
		k := r.key()
		present[k] = true
		f, known := t.st.Findings[k]
		switch {
		case !known:
			f.FirstSeen = now
			if !t.quiet {
				opened = append(opened, t.events("opened", Tracked{Record: r, FirstSeen: now}, now)...)
			}
		case f.Record.signature() != r.signature():
			changed = append(changed, t.events("changed", Tracked{Record: r, FirstSeen: f.FirstSeen}, now)...)
		}
		f.Record, f.LastSeen, f.Gone = r, now, time.Time{}
		t.st.Findings[k] = f
	}
	for _, k := range slices.Sorted(maps.Keys(t.st.Findings)) {
		f := t.st.Findings[k]
		switch {
		case present[k]:
		case f.Gone.IsZero():
			f.Gone = now
			t.st.Findings[k] = f
		case now.Sub(f.Gone) >= t.resolveAfter:
			resolved = append(resolved, t.events("resolved", f, now)...)
			delete(t.st.Findings, k)
		}
	}
	t.quiet = false

	out := slices.Concat(resolved, changed, opened)
	if t.lastSnapshot.IsZero() || now.Sub(t.lastSnapshot) >= t.snapshotInterval {
		t.lastSnapshot = now
		for _, k := range slices.Sorted(maps.Keys(t.st.Findings)) {
			out = append(out, t.events("snapshot", t.st.Findings[k], now)...)
		}
	}
	return out
}

// events returns one line per package of the finding, so every line is flat; one line without a package when none is
// known.
func (t *Tracker) events(action string, f Tracked, now time.Time) []Event {
	stamp := func(at time.Time) string {
		if at.IsZero() {
			return ""
		}
		return at.UTC().Format(time.RFC3339)
	}
	r := f.Record
	e := Event{Timestamp: stamp(now), Kind: "state", Action: action, Dataset: "kubescape.finding", CVE: r.CVE,
		Severity: r.Severity, Published: stamp(r.Published), Scanner: "Kubescape", Cluster: t.cluster,
		Namespace: r.Namespace, OwnerKind: r.Kind, Workload: r.Workload, Container: r.Container, Image: r.Image,
		Tag: r.Tag, Digests: r.Digests, Priority: r.Priority, KEV: r.KEV, KEVSource: r.KEVSource, EUVD: r.EUVD,
		Ransom: r.Ransomware, Exposed: r.Exposed, Due: stamp(r.Due), SLA: r.SLA, FirstSeen: stamp(f.FirstSeen),
		Round: stamp(now)}
	if r.EPSS >= 0 {
		e.EPSS = &r.EPSS
	}
	if action == "resolved" {
		e.LastSeen = stamp(f.LastSeen)
	}
	if len(r.Packages) == 0 {
		return []Event{e}
	}
	out := make([]Event, 0, len(r.Packages))
	for _, p := range r.Packages {
		e.Package, e.Version, e.Fixed = p.Name, p.Version, p.FixedVersion
		out = append(out, e)
	}
	return out
}

// writeEvents writes one JSON object per line.
func writeEvents(w io.Writer, events []Event) error {
	enc := json.NewEncoder(w)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}

// firstAttempts returns a wrapper for the refresh functions of n feeds and a channel that closes when each wrapped
// function has returned once, with or without an error: the first round of the findings log waits for it, so a
// snapshot without the exploited lists is not followed by a wave of changes. A failed feed does not hold the log up.
func firstAttempts(n int) (wrap func(func(context.Context) error) func(context.Context) error, done <-chan struct{}) {
	ch := make(chan struct{})
	if n == 0 {
		close(ch)
	}
	var mu sync.Mutex
	return func(fn func(context.Context) error) func(context.Context) error {
		var once sync.Once
		return func(ctx context.Context) error {
			err := fn(ctx)
			once.Do(func() {
				mu.Lock()
				defer mu.Unlock()
				if n--; n == 0 {
					close(ch)
				}
			})
			return err
		}
	}, ch
}

const stateFile = "findings-log.json"

// loadState reads the tracked findings from dir; a missing file is a fresh start.
func loadState(dir string) (State, error) {
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, fmt.Errorf("%s: %w", stateFile, err)
	}
	return s, nil
}

func saveState(dir string, s State) error { return saveJSON(dir, stateFile, s) }
