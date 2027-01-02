package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseCVERecord(t *testing.T) {
	f, err := os.Open("testdata/cve-record.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := parseCVERecord(f)
	if want := time.Date(2023, 7, 19, 17, 51, 39, 739000000, time.UTC); err != nil || !got.Equal(want) {
		t.Fatalf("got %v, %v; want %v", got, err, want)
	}
	// Older records have no zone.
	got, err = parseCVERecord(strings.NewReader(`{"cveMetadata":{"datePublished":"2024-05-14T16:00:00"}}`))
	if want := time.Date(2024, 5, 14, 16, 0, 0, 0, time.UTC); err != nil || !got.Equal(want) {
		t.Fatalf("without a zone: got %v, %v; want %v", got, err, want)
	}
	// A rejected ID has a record without a publication date: an answer, not a failure.
	for _, doc := range []string{`{"cveMetadata":{"state":"REJECTED"}}`, `{}`} {
		if _, err := parseCVERecord(strings.NewReader(doc)); !errors.Is(err, errNoDate) {
			t.Errorf("parseCVERecord(%s): %v, want errNoDate", doc, err)
		}
	}
	// An error page is no record at all.
	if _, err := parseCVERecord(strings.NewReader(`<html>`)); err == nil || errors.Is(err, errNoDate) {
		t.Errorf("parseCVERecord(<html>): %v, want a parse error", err)
	}
}

func TestFetchPublished(t *testing.T) {
	record, err := os.ReadFile("testdata/cve-record.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/CVE-2023-3519":
			w.Write(record)
		case "/CVE-2026-1":
			w.WriteHeader(http.StatusNotFound) // a reserved ID
		default:
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	if got, _, err := fetchPublished(ctx, srv.Client(), srv.URL+"/CVE-2023-3519"); err != nil || got.Year() != 2023 {
		t.Errorf("a record: %v, %v", got, err)
	}
	if _, _, err := fetchPublished(ctx, srv.Client(), srv.URL+"/CVE-2026-1"); !errors.Is(err, errNoDate) {
		t.Errorf("404: %v, want errNoDate", err)
	}
	if _, _, err := fetchPublished(ctx, srv.Client(), srv.URL+"/x"); err == nil || errors.Is(err, errNoDate) {
		t.Errorf("429: %v, want an error of the source", err)
	}
}

func TestDatesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	want := Dates{
		Published: map[string]time.Time{"CVE-2024-1": time.Date(2024, 1, 2, 3, 4, 5, 6000000, time.UTC)},
		FixSeen:   map[string]time.Time{"CVE-2024-1": day(t, "2026-12-30"), "GHSA-x": day(t, "2026-12-29")},
		Seen: map[string]Seen{"app/Deployment/web/nginx/CVE-2024-1": {
			First: day(t, "2026-12-28"), Last: day(t, "2026-12-30")}},
	}
	// Twice: the second write replaces the first.
	for range 2 {
		if err := saveDates(dir, want); err != nil {
			t.Fatal(err)
		}
	}
	got, err := loadDates(dir)
	if err != nil {
		t.Fatal(err)
	}
	same := func(a, b map[string]time.Time) bool {
		if len(a) != len(b) {
			return false
		}
		for k, v := range a {
			if !v.Equal(b[k]) {
				return false
			}
		}
		return true
	}
	k := "app/Deployment/web/nginx/CVE-2024-1"
	g, w := got.Seen[k], want.Seen[k]
	if len(got.Seen) != 1 || !g.First.Equal(w.First) || !g.Last.Equal(w.Last) {
		t.Fatalf("seen: got %+v, want %+v", got.Seen, want.Seen)
	}
	if !same(got.Published, want.Published) || !same(got.FixSeen, want.FixSeen) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("%d files in the cache directory, want only %s", len(entries), datesFile)
	}
}

func TestLoadDatesTolerates(t *testing.T) {
	dir := t.TempDir()
	d, err := loadDates(dir)
	if err != nil || d.Published == nil || d.FixSeen == nil {
		t.Fatalf("no file: got %+v, %v; want empty maps and no error", d, err)
	}
	if err := os.WriteFile(filepath.Join(dir, datesFile), []byte(`{"publ`), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err = loadDates(dir)
	if err == nil || d.Published == nil || d.FixSeen == nil || len(d.Published) != 0 {
		t.Fatalf("half a file: got %+v, %v; want empty maps and an error", d, err)
	}
	// A file that holds only one of the two maps still gives two.
	if err := os.WriteFile(filepath.Join(dir, datesFile), []byte(`{"published":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if d, err = loadDates(dir); err != nil || d.FixSeen == nil {
		t.Fatalf("one map: got %+v, %v", d, err)
	}
	// A file of a version that did not remember the sightings yet keeps its dates.
	old := `{"published":{},"fixSeen":{"CVE-2024-1":"2026-12-30T00:00:00Z"}}`
	if err := os.WriteFile(filepath.Join(dir, datesFile), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if d, err = loadDates(dir); err != nil || d.Seen == nil || len(d.FixSeen) != 1 {
		t.Fatalf("a file without sightings: got %+v, %v", d, err)
	}
	if d, _ = loadDates(t.TempDir()); d.Seen == nil {
		t.Fatal("no file: want an empty map of sightings")
	}
}

func TestSaveDatesLeavesNoTemporaryFileOnError(t *testing.T) {
	dir := t.TempDir()
	// A directory in the place of the file makes the rename fail.
	if err := os.Mkdir(filepath.Join(dir, datesFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveDates(dir, Dates{}); err == nil {
		t.Fatal("want an error")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Fatalf("%d entries, want the temporary file removed", len(entries))
	}
}

func TestLookupRound(t *testing.T) {
	at := day(t, "2026-12-01")
	down := errors.New("down")
	var asked []string
	// get answers with the error answer(id) returns, or with a date.
	pause := time.Duration(0)
	get := func(answer func(string) error) func(context.Context, string) (time.Time, time.Duration, error) {
		asked = nil
		return func(_ context.Context, id string) (time.Time, time.Duration, error) {
			asked = append(asked, id)
			if err := answer(id); err != nil {
				return time.Time{}, pause, err
			}
			return at, pause, nil
		}
	}
	only := func(id string, err error) func(string) error {
		return func(got string) error {
			if got == id {
				return err
			}
			return nil
		}
	}
	bg := context.Background()

	found, failed, err := lookupRound(bg, []string{"a", "b", "c"}, get(only("b", down)))
	if len(found) != 2 || !found["a"].Equal(at) || !found["c"].Equal(at) || !slices.Equal(failed, []string{"b"}) ||
		len(asked) != 3 || !errors.Is(err, down) {
		t.Fatalf("one failure: found %v, failed %v, asked %v, err %v", found, failed, asked, err)
	}

	// An ID without a date is asked again later, and the source did answer: no error.
	ids := []string{"1", "2", "3", "4", "5", "6", "7", "8"}
	found, failed, err = lookupRound(bg, ids, get(func(string) error { return errNoDate }))
	if len(found) != 0 || len(failed) != 8 || len(asked) != 8 || err != nil {
		t.Fatalf("no dates: found %v, failed %v, asked %v, err %v", found, failed, asked, err)
	}

	// Five failures in a row end the round; the rest is not asked and not reported as failed.
	found, failed, err = lookupRound(bg, ids, get(func(string) error { return down }))
	if len(found) != 0 || !slices.Equal(failed, ids[:5]) || len(asked) != 5 || err == nil {
		t.Fatalf("all fail: found %v, failed %v, asked %v, err %v", found, failed, asked, err)
	}

	// An answer in between starts the count again.
	found, failed, _ = lookupRound(bg, ids, get(func(id string) error {
		if id == "5" {
			return nil
		}
		return down
	}))
	if len(found) != 1 || len(failed) != 7 || len(asked) != 8 {
		t.Fatalf("an answer in between: found %v, failed %v, asked %v", found, failed, asked)
	}

	ctx, cancel := context.WithCancel(bg)
	cancel()
	found, failed, _ = lookupRound(ctx, ids, get(func(string) error { return nil }))
	if len(found) != 0 || len(failed) != 0 || len(asked) != 0 {
		t.Fatalf("cancelled: found %v, failed %v, asked %v", found, failed, asked)
	}

	// The source says how long to wait before the next request; nothing waits after the last one, which asks for an
	// hour here.
	asked = nil
	ctx, cancel = context.WithTimeout(bg, 5*time.Second)
	defer cancel()
	start := time.Now()
	found, _, _ = lookupRound(ctx, ids[:3], func(_ context.Context, id string) (time.Time, time.Duration, error) {
		if id == "3" {
			return at, time.Hour, nil
		}
		return at, 30 * time.Millisecond, nil
	})
	if took := time.Since(start); len(found) != 3 || took < 60*time.Millisecond || took > 4*time.Second {
		t.Fatalf("three lookups 30 ms apart: found %v in %v, want two pauses", found, took)
	}
}

func TestNextPause(t *testing.T) {
	const limit, remaining, reset = "RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset"
	h := func(kv ...string) http.Header {
		h := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			h.Set(kv[i], kv[i+1])
		}
		return h
	}
	for _, c := range []struct {
		name   string
		status int
		header http.Header
		want   time.Duration
	}{
		{"room left: go on at once", 200, h(limit, "25000", remaining, "20000", reset, "40"), 0},
		{"a fifth left: wait for the window", 200, h(limit, "25000", remaining, "4999", reset, "40"), 40 * time.Second},
		{"no limit reported: the fixed pause", 200, h(), defaultPause},
		{"a header that is no number: the fixed pause", 200, h(limit, "x", remaining, "1"), defaultPause},
		{"refused: as long as it says", 429, h("Retry-After", "7"), 7 * time.Second},
		{"refused without Retry-After: the window", 429, h(reset, "12"), 12 * time.Second},
		{"refused without a word: a minute", 429, h(), time.Minute},
		{"never longer than five minutes", 429, h("Retry-After", "86400"), 5 * time.Minute},
	} {
		if got := nextPause(c.status, c.header); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
