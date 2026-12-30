package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

func record(cve string, priority int, digest string) Record {
	return Record{Namespace: "app", Kind: "Deployment", Workload: "web", Container: "nginx", CVE: cve,
		Severity: "high", Priority: priority, EPSS: -1, Digests: []string{digest},
		Packages: []Package{{"openssl", "1.0", ""}}}
}

func actions(events []Event) []string {
	out := []string{}
	for _, e := range events {
		out = append(out, e.Action+" "+e.CVE)
	}
	return out
}

func wantActions(t *testing.T, got []Event, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if !reflect.DeepEqual(actions(got), want) {
		t.Errorf("got %v, want %v", actions(got), want)
	}
}

func newTracker() *Tracker { return NewTracker("prod", time.Hour, 24*time.Hour, State{}) }

func TestFirstRoundIsASnapshot(t *testing.T) {
	got := newTracker().Round([]Record{record("CVE-1", 7, digestA), record("CVE-2", 7, digestA)}, t0)
	wantActions(t, got, "snapshot CVE-1", "snapshot CVE-2")
	if got[0].Round != got[1].Round || got[0].Round != "2026-12-30T10:00:00Z" || got[0].Cluster != "prod" {
		t.Errorf("round %q and %q, cluster %q", got[0].Round, got[1].Round, got[0].Cluster)
	}
}

func TestOpenedChangedResolved(t *testing.T) {
	tr := newTracker()
	tr.Round([]Record{record("CVE-1", 7, digestA)}, t0)
	both := []Record{record("CVE-1", 7, digestA), record("CVE-2", 7, digestA)}
	wantActions(t, tr.Round(both, t0.Add(5*time.Minute)), "opened CVE-2")
	// A failed refresh never reaches Round: the next good one compares with the last good one.
	wantActions(t, tr.Round(both, t0.Add(15*time.Minute)))
	wantActions(t, tr.Round([]Record{record("CVE-1", 3, digestA), record("CVE-2", 7, digestA)}, t0.Add(20*time.Minute)),
		"changed CVE-1")
}

func TestResolveWaits(t *testing.T) {
	tr := newTracker()
	tr.Round([]Record{record("CVE-1", 7, digestA)}, t0)
	wantActions(t, tr.Round(nil, t0.Add(5*time.Minute)))
	wantActions(t, tr.Round(nil, t0.Add(64*time.Minute)))
	got := tr.Round(nil, t0.Add(65*time.Minute))
	wantActions(t, got, "resolved CVE-1")
	// The line comes an hour late; last_seen says when the finding was last there.
	if got[0].LastSeen != "2026-12-30T10:00:00Z" || got[0].FirstSeen != "2026-12-30T10:00:00Z" {
		t.Errorf("last_seen %q, first_seen %q", got[0].LastSeen, got[0].FirstSeen)
	}
	wantActions(t, tr.Round(nil, t0.Add(70*time.Minute)))
	back := tr.Round([]Record{record("CVE-1", 7, digestA)}, t0.Add(2*time.Hour))
	wantActions(t, back, "opened CVE-1")
	if back[0].FirstSeen != "2026-12-30T12:00:00Z" || back[0].LastSeen != "" {
		t.Errorf("first_seen %q, last_seen %q", back[0].FirstSeen, back[0].LastSeen)
	}
}

func TestRolloutIsAChange(t *testing.T) {
	tr := newTracker()
	tr.Round([]Record{record("CVE-1", 7, digestA)}, t0)
	wantActions(t, tr.Round(nil, t0.Add(5*time.Minute)))
	got := tr.Round([]Record{record("CVE-1", 7, digestB)}, t0.Add(25*time.Minute))
	wantActions(t, got, "changed CVE-1")
	if got[0].FirstSeen != "2026-12-30T10:00:00Z" {
		t.Errorf("first_seen %q", got[0].FirstSeen)
	}
	// It was back in time: an hour after it went missing nothing is resolved.
	wantActions(t, tr.Round([]Record{record("CVE-1", 7, digestB)}, t0.Add(70*time.Minute)))
}

func TestSnapshotInterval(t *testing.T) {
	tr := newTracker()
	tr.Round([]Record{record("CVE-1", 7, digestA), record("CVE-2", 7, digestA)}, t0)
	wantActions(t, tr.Round([]Record{record("CVE-1", 7, digestA)}, t0.Add(23*time.Hour+30*time.Minute)))
	// CVE-2 is gone but not resolved yet: it is still in the snapshot, so a snapshot is what the events add up to.
	wantActions(t, tr.Round([]Record{record("CVE-1", 7, digestA)}, t0.Add(24*time.Hour)),
		"snapshot CVE-1", "snapshot CVE-2")
}

func TestTrackerFromState(t *testing.T) {
	old := newTracker()
	old.Round([]Record{record("CVE-1", 7, digestA), record("CVE-2", 7, digestA)}, t0)
	b, err := json.Marshal(old.State())
	if err != nil {
		t.Fatal(err)
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}

	// After a restart CVE-2 is gone: no opened for CVE-1, a snapshot of both, and CVE-2 resolved after its hour.
	tr := NewTracker("prod", time.Hour, 24*time.Hour, st)
	first := tr.Round([]Record{record("CVE-1", 7, digestA)}, t0.Add(10*time.Minute))
	wantActions(t, first, "snapshot CVE-1", "snapshot CVE-2")
	if first[0].FirstSeen != "2026-12-30T10:00:00Z" {
		t.Errorf("first_seen %q", first[0].FirstSeen)
	}
	wantActions(t, tr.Round([]Record{record("CVE-1", 7, digestA)}, t0.Add(70*time.Minute)), "resolved CVE-2")
}

func TestOneLinePerPackage(t *testing.T) {
	two := record("CVE-1", 7, digestA)
	two.Packages = []Package{{"libssl", "1.0", "1.2"}, {"openssl", "1.0", ""}}
	none := record("CVE-2", 7, digestA)
	none.Packages = nil
	got := newTracker().Round([]Record{two, none}, t0)
	wantActions(t, got, "snapshot CVE-1", "snapshot CVE-1", "snapshot CVE-2")
	if got[0].Package != "libssl" || got[0].Fixed != "1.2" || got[1].Package != "openssl" || got[2].Package != "" {
		t.Errorf("packages %q %q, %q, %q", got[0].Package, got[0].Fixed, got[1].Package, got[2].Package)
	}
	got[0].Package, got[0].Fixed, got[1].Package = "", "", ""
	if !reflect.DeepEqual(got[0], got[1]) {
		t.Errorf("the lines of one finding differ in more than the package:\n%+v\n%+v", got[0], got[1])
	}
}

func TestWriteEvents(t *testing.T) {
	scored := record("CVE-1", 1, digestA)
	scored.EPSS, scored.KEV, scored.KEVSource = 0.42, true, "cisa"
	scored.Published = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	if err := writeEvents(&buf, newTracker().Round([]Record{scored, record("CVE-2", 7, digestA)}, t0)); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2:\n%s", len(lines), buf.String())
	}
	var first, second map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"@timestamp": "2026-12-30T10:00:00Z", "event.kind": "state", "event.action": "snapshot",
		"event.dataset": "kubescape.finding", "vulnerability.id": "CVE-1", "vulnerability.severity": "high",
		"vulnerability.published": "2026-12-01T00:00:00Z", "vulnerability.scanner.vendor": "Kubescape",
		"orchestrator.cluster.name": "prod", "orchestrator.namespace": "app",
		"orchestrator.resource.type": "Deployment", "orchestrator.resource.name": "web", "container.name": "nginx",
		"container.image.hash.all": []any{digestA}, "package.name": "openssl", "package.version": "1.0",
		"priority": 1.0, "kev.listed": true, "kev.source": "cisa", "exposed": false, "epss.score": 0.42,
		"first_seen": "2026-12-30T10:00:00Z", "round": "2026-12-30T10:00:00Z"}
	if !reflect.DeepEqual(first, want) {
		t.Errorf("got\n%v\nwant\n%v", first, want)
	}
	// What is not known is absent, not zero or empty.
	for _, k := range []string{"epss.score", "vulnerability.published", "due", "sla", "last_seen", "kev.source"} {
		if _, ok := second[k]; ok {
			t.Errorf("the line without a score or dates has %q", k)
		}
	}
	// No key is a prefix of another: a parser that expands the dots could not hold both.
	for a := range first {
		for b := range first {
			if strings.HasPrefix(b, a+".") {
				t.Errorf("key %q is a prefix of %q", a, b)
			}
		}
	}
}

func TestFirstAttempts(t *testing.T) {
	closed := func(ch <-chan struct{}) bool {
		select {
		case <-ch:
			return true
		default:
			return false
		}
	}
	wrap, done := firstAttempts(2)
	ok := wrap(func(context.Context) error { return nil })
	failing := wrap(func(context.Context) error { return errors.New("down") })
	_ = ok(context.Background())
	_ = ok(context.Background())
	if closed(done) {
		t.Fatal("done after one of two feeds")
	}
	// A feed that fails has had its attempt: the log does not wait for a success.
	if err := failing(context.Background()); err == nil {
		t.Error("the wrapper swallowed the error")
	}
	if !closed(done) {
		t.Fatal("not done after both feeds")
	}
	_ = failing(context.Background())
	if _, none := firstAttempts(0); !closed(none) {
		t.Error("without feeds there is nothing to wait for")
	}
}

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if s, err := loadState(dir); err != nil || s.Findings != nil {
		t.Errorf("missing file: %+v, %v", s, err)
	}
	tr := newTracker()
	tr.Round([]Record{record("CVE-1", 7, digestA)}, t0)
	if err := saveState(dir, tr.State()); err != nil {
		t.Fatal(err)
	}
	got, err := loadState(dir)
	if err != nil || !reflect.DeepEqual(got, tr.State()) {
		t.Errorf("got %+v, %v\nwant %+v", got, err, tr.State())
	}
	if err := os.WriteFile(filepath.Join(dir, stateFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadState(dir); err == nil {
		t.Error("a broken file gave no error")
	}
}
