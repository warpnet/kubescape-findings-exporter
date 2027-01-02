package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Dates is what the exporter remembers: per CVE ID when the CVE was published and when this exporter first saw a fix
// for it, and per finding (seenKey) when it was seen on the cluster. No scan result holds any of them. FixSeen and
// Seen are only filled with a cache directory: without one every restart would set every clock to now.
type Dates struct {
	Published map[string]time.Time `json:"published"`
	FixSeen   map[string]time.Time `json:"fixSeen"`
	Seen      map[string]Seen      `json:"seen"`
}

// Seen is when this exporter first and last saw a finding.
type Seen struct {
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// seenGrace is how long a finding may be missing before its first sighting is forgotten. A rollout or scan data that
// lags takes a finding away for a round or an hour; that must not give it a new term. After a day it was fixed, and
// a return is a new finding.
const seenGrace = 24 * time.Hour

const datesFile = "cve-dates.json"

// errNoDate says the source answered and has no publication date: the ID is reserved or rejected. That is an answer,
// not a failure of the source, so it does not count against it.
var errNoDate = errors.New("no publication date")

// defaultPause is the time between two lookups at a source that does not report its rate limit.
const defaultPause = 500 * time.Millisecond

// fetchPublished asks for the CVE Record at url and returns its publication time, and how long to wait before the next
// request.
func fetchPublished(ctx context.Context, hc *http.Client, url string) (time.Time, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return time.Time{}, defaultPause, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return time.Time{}, defaultPause, err
	}
	defer resp.Body.Close()
	pause := nextPause(resp.StatusCode, resp.Header)
	switch resp.StatusCode {
	case http.StatusOK:
		t, err := parseCVERecord(resp.Body)
		return t, pause, err
	case http.StatusNotFound:
		return time.Time{}, pause, errNoDate
	}
	return time.Time{}, pause, fmt.Errorf("%s: %s", url, resp.Status)
}

// nextPause reads from an answer how long to wait before the next request. cve.org reports its limit (the RateLimit
// headers) and it is one limit for all its users: with more than a fifth of the window left the next request goes at
// once, below that it waits for the next window, so this exporter is never the one that uses it up. A refusal (429)
// waits as long as it says. A source that reports nothing gets a fixed pause.
func nextPause(status int, h http.Header) time.Duration {
	seconds := func(name string) (int, bool) {
		n, err := strconv.Atoi(h.Get(name))
		return n, err == nil && n >= 0
	}
	pause := defaultPause
	reset, hasReset := seconds("RateLimit-Reset")
	limit, hasLimit := seconds("RateLimit-Limit")
	remaining, hasRemaining := seconds("RateLimit-Remaining")
	switch {
	case status == http.StatusTooManyRequests:
		pause = time.Minute
		if after, ok := seconds("Retry-After"); ok {
			pause = time.Duration(after) * time.Second
		} else if hasReset {
			pause = time.Duration(reset) * time.Second
		}
	case hasLimit && hasRemaining && remaining*5 >= limit:
		pause = 0
	case hasLimit && hasRemaining && hasReset:
		pause = time.Duration(reset) * time.Second
	}
	// A source that asks for hours is asked again in the next round instead.
	return min(pause, 5*time.Minute)
}

// parseCVERecord reads the publication time of one CVE Record (cve.org's JSON 5 format). A rejected ID has a record
// without one: errNoDate.
func parseCVERecord(r io.Reader) (time.Time, error) {
	var doc struct {
		Metadata struct {
			Published string `json:"datePublished"`
		} `json:"cveMetadata"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return time.Time{}, fmt.Errorf("cve record: %w", err)
	}
	// Older records carry the time without a zone; it is UTC.
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, doc.Metadata.Published); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errNoDate
}

// loadDates reads the cache file in dir. The maps are never nil; a missing file is an empty cache. After an error the
// caller starts empty too: the cache only saves lookups, and a broken one must not stop the exporter.
func loadDates(dir string) (Dates, error) {
	empty := Dates{Published: map[string]time.Time{}, FixSeen: map[string]time.Time{}, Seen: map[string]Seen{}}
	b, err := os.ReadFile(filepath.Join(dir, datesFile))
	if errors.Is(err, fs.ErrNotExist) {
		return empty, nil
	}
	if err != nil {
		return empty, err
	}
	var d Dates
	if err := json.Unmarshal(b, &d); err != nil {
		return empty, fmt.Errorf("%s: %w", datesFile, err)
	}
	if d.Published == nil {
		d.Published = empty.Published
	}
	if d.FixSeen == nil {
		d.FixSeen = empty.FixSeen
	}
	if d.Seen == nil {
		d.Seen = empty.Seen
	}
	return d, nil
}

// saveDates writes the cache file in dir.
func saveDates(dir string, d Dates) error { return saveJSON(dir, datesFile, d) }

// saveJSON writes v as the file name in dir. It is written next to the file and renamed over it, so a crash or a full
// volume never leaves half a file behind.
func saveJSON(dir, name string, v any) error {
	f, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(v)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(dir, name))
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// lookupRound asks get for every ID, one at a time, and waits between two as long as get says. It returns what it
// learned, the IDs it got no date for (to ask again later, not at once) and the last error of the source, nil when it
// answered every time. Five such errors in a row end the round: the source is down or keeps refusing, and the answer
// to both is to stop asking. The IDs not reached are in neither result.
func lookupRound(ctx context.Context, ids []string,
	get func(context.Context, string) (time.Time, time.Duration, error)) (found map[string]time.Time, failed []string,
	err error) {
	found = map[string]time.Time{}
	inARow := 0
	var pause time.Duration
	for i, id := range ids {
		if i > 0 && pause > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(pause):
			}
		}
		if ctx.Err() != nil {
			break
		}
		t, wait, gerr := get(ctx, id)
		pause = wait
		switch {
		case gerr == nil:
			found[id], inARow = t, 0
		case errors.Is(gerr, errNoDate):
			failed, inARow = append(failed, id), 0
		default:
			failed, err = append(failed, id), gerr
			if inARow++; inARow == 5 {
				return found, failed, err
			}
		}
	}
	return found, failed, err
}
