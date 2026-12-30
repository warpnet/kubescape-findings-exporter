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
	if got, err := fetchPublished(ctx, srv.Client(), srv.URL+"/CVE-2023-3519"); err != nil || got.Year() != 2023 {
		t.Errorf("a record: %v, %v", got, err)
	}
	if _, err := fetchPublished(ctx, srv.Client(), srv.URL+"/CVE-2026-1"); !errors.Is(err, errNoDate) {
		t.Errorf("404: %v, want errNoDate", err)
	}
	if _, err := fetchPublished(ctx, srv.Client(), srv.URL+"/x"); err == nil || errors.Is(err, errNoDate) {
		t.Errorf("429: %v, want an error of the source", err)
	}
}

func TestDatesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	want := Dates{
		Published: map[string]time.Time{"CVE-2024-1": time.Date(2024, 1, 2, 3, 4, 5, 6000000, time.UTC)},
		FixSeen:   map[string]time.Time{"CVE-2024-1": day(t, "2026-12-30"), "GHSA-x": day(t, "2026-12-29")},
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
	get := func(answer func(string) error) func(context.Context, string) (time.Time, error) {
		asked = nil
		return func(_ context.Context, id string) (time.Time, error) {
			asked = append(asked, id)
			if err := answer(id); err != nil {
				return time.Time{}, err
			}
			return at, nil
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

	found, failed, err := lookupRound(bg, []string{"a", "b", "c"}, 0, get(only("b", down)))
	if len(found) != 2 || !found["a"].Equal(at) || !found["c"].Equal(at) || !slices.Equal(failed, []string{"b"}) ||
		len(asked) != 3 || !errors.Is(err, down) {
		t.Fatalf("one failure: found %v, failed %v, asked %v, err %v", found, failed, asked, err)
	}

	// An ID without a date is asked again later, and the source did answer: no error.
	ids := []string{"1", "2", "3", "4", "5", "6", "7", "8"}
	found, failed, err = lookupRound(bg, ids, 0, get(func(string) error { return errNoDate }))
	if len(found) != 0 || len(failed) != 8 || len(asked) != 8 || err != nil {
		t.Fatalf("no dates: found %v, failed %v, asked %v, err %v", found, failed, asked, err)
	}

	// Five failures in a row end the round; the rest is not asked and not reported as failed.
	found, failed, err = lookupRound(bg, ids, 0, get(func(string) error { return down }))
	if len(found) != 0 || !slices.Equal(failed, ids[:5]) || len(asked) != 5 || err == nil {
		t.Fatalf("all fail: found %v, failed %v, asked %v, err %v", found, failed, asked, err)
	}

	// An answer in between starts the count again.
	found, failed, _ = lookupRound(bg, ids, 0, get(func(id string) error {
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
	found, failed, _ = lookupRound(ctx, ids, time.Hour, get(func(string) error { return nil }))
	if len(found) != 0 || len(failed) != 0 || len(asked) != 0 {
		t.Fatalf("cancelled: found %v, failed %v, asked %v", found, failed, asked)
	}
}
