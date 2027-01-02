// kubescape-findings-exporter serves per-CVE and configuration posture Prometheus series from Kubescape results.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"k8s.io/client-go/rest"
)

func main() {
	namespace := flag.String("namespace", "kubescape", "namespace of the Kubescape VulnerabilityManifests")
	interval := flag.Duration("interval", 5*time.Minute, "time between two lists of all manifests")
	minSeverity := flag.String("min-severity", "medium", "lowest severity exported: negligible, low, medium, high or critical")
	pageSize := flag.Int("page-size", 10, "manifests per list request; bounds memory, manifests are large")
	clusterPageSize := flag.Int("cluster-page-size", 500,
		"objects per list request for the exposure (routes, services, endpointslices, pods, replicasets) and the "+
			"configuration scan summaries")
	gatewayAccess := flag.String("gateway-access", "",
		"comma-separated gateway=public|restricted overriding the derived access, for a firewall or cloud rule "+
			"outside the cluster; gateway as in the gateway label (Gateway or Service namespace/name, ingress class)")
	listen := flag.String("listen", ":8080", "address for /metrics and /healthz")
	feedInterval := flag.Duration("feed-interval", 6*time.Hour,
		"time between two downloads of the EPSS, KEV, EUVD, frameworks and sections feeds")
	epssURL := flag.String("epss-url", "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
		"daily EPSS scores (gzipped CSV); empty disables EPSS")
	kevURL := flag.String("kev-url", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		"CISA Known Exploited Vulnerabilities catalog (JSON); empty disables KEV")
	euvdURL := flag.String("euvd-url", "https://euvdservices.enisa.europa.eu/api/kev/dump",
		"ENISA's EUVD exploited vulnerabilities list (JSON); empty disables it")
	frameworksURL := flag.String("frameworks-url",
		"https://github.com/kubescape/regolibrary/releases/download/v2.0.39/FWName_CID_CName",
		"Kubescape regolibrary control-to-framework mapping (CSV); empty maps every control to unmapped")
	sectionsURL := flag.String("sections-url",
		"https://github.com/kubescape/regolibrary/releases/download/v2.0.39/frameworks",
		"Kubescape regolibrary frameworks (JSON) for the CIS sections; empty disables them")
	cveURL := flag.String("cve-url", "https://cveawg.mitre.org/api/cve/",
		"prefix of the CVE Record of one CVE (JSON), asked once per CVE on the cluster for its publication date; "+
			"empty disables the lookups")
	cacheDir := flag.String("cache-dir", "",
		"directory on a persistent volume for the dates per CVE: the publication dates, to not ask for them again "+
			"after a restart, and when a fix was first seen, which is only kept with this set")
	var sla SLA
	flag.DurationVar(&sla.Exploited, "sla-exploited", 0,
		"SLA: time to remove a CVE after it was listed as exploited (CISA KEV, ENISA EUVD), e.g. 48h; 0 disables")
	flag.DurationVar(&sla.Critical, "sla-critical", 0, "SLA: time to remove a critical CVE, e.g. 168h; 0 disables")
	flag.DurationVar(&sla.High, "sla-high", 0, "SLA: time to remove a high CVE, e.g. 336h; 0 disables")
	flag.DurationVar(&sla.Other, "sla-other", 0, "SLA: time to remove any other CVE, e.g. 720h; 0 disables")
	flag.StringVar(&sla.From, "sla-from", fromFix,
		"SLA: the moment the terms count from: fix (this exporter first saw a fix; no deadline without one), seen "+
			"(this exporter first saw the finding on the cluster) or published (the CVE was published). fix and seen "+
			"need --cache-dir")
	findingsLog := flag.Bool("findings-log", false,
		"write the findings as JSON lines to stdout, for the cluster's log pipeline: every finding at start and every "+
			"--snapshot-interval, and each one that opens, changes or resolves; needs --cluster-name")
	clusterName := flag.String("cluster-name", "", "name of this cluster in every line of the findings log")
	snapshotInterval := flag.Duration("snapshot-interval", 24*time.Hour,
		"findings log: time between two lists of every finding")
	resolveAfter := flag.Duration("resolve-after", time.Hour,
		"findings log: how long a finding must be gone before it is reported as resolved; a rollout hides it for "+
			"a while")
	flag.Parse()

	if _, ok := severityRanks[*minSeverity]; !ok {
		slog.Error("invalid --min-severity", "value", *minSeverity)
		os.Exit(2)
	}
	if *findingsLog && *clusterName == "" {
		slog.Error("--findings-log needs --cluster-name: the lines carry no cluster label as the metrics do")
		os.Exit(2)
	}

	access := map[string]string{}
	for _, v := range strings.Split(*gatewayAccess, ",") {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		gw, acc, _ := strings.Cut(v, "=")
		if gw == "" || (acc != "public" && acc != "restricted") {
			slog.Error("invalid --gateway-access, want gateway=public or gateway=restricted", "value", v)
			os.Exit(2)
		}
		access[gw] = acc
	}

	cfg, err := rest.InClusterConfig()
	if err != nil {
		slog.Error("in-cluster config", "err", err)
		os.Exit(1)
	}
	hc, err := rest.HTTPClientFor(cfg)
	if err != nil {
		slog.Error("http client", "err", err)
		os.Exit(1)
	}

	if !slices.Contains([]string{fromFix, fromSeen, fromPublished}, sla.From) {
		slog.Error("--sla-from must be fix, seen or published", "value", sla.From)
		os.Exit(2)
	}
	if sla.From != fromPublished && *cacheDir == "" && sla != (SLA{From: sla.From}) {
		// Not an error: the exporter is useful without deadlines, and a restart must not start every clock again.
		slog.Warn("no SLA deadlines: --sla-from needs --cache-dir to remember its moments across restarts",
			"sla-from", sla.From)
	}
	var dates Dates
	if *cacheDir != "" {
		// A broken cache costs the lookups again and restarts the fix clocks; it must not keep the exporter down.
		if dates, err = loadDates(*cacheDir); err != nil {
			slog.Warn("read the date cache, starting without it", "err", err)
		}
	}
	collector := NewCollector(sla, dates, *cacheDir != "")
	persist := func() {
		if *cacheDir == "" {
			return
		}
		if d, changed := collector.TakeDates(); changed {
			if err := saveDates(*cacheDir, d); err != nil {
				slog.Error("write the date cache", "err", err)
			}
		}
	}
	reg := prometheus.NewRegistry()
	reg.MustRegister(collector, collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	list := func(ctx context.Context) ([]Manifest, error) {
		return listManifests(ctx, hc, cfg.Host, *namespace, *pageSize)
	}
	cluster := func(ctx context.Context) (Cluster, error) {
		c, err := listCluster(ctx, hc, cfg.Host, *clusterPageSize)
		c.Access = access
		return c, err
	}
	summaries := func(ctx context.Context) ([]Summary, error) {
		return listSummaries(ctx, hc, cfg.Host, *clusterPageSize)
	}

	// The findings log: stdout holds its lines and nothing else, the exporter's own messages go to stderr (slog).
	wrapFeed := func(fn func(context.Context) error) func(context.Context) error { return fn }
	logFindings := func() {}
	if *findingsLog {
		feeds := 0
		for _, u := range []string{*epssURL, *kevURL, *euvdURL} {
			if u != "" {
				feeds++
			}
		}
		var feedsTried <-chan struct{}
		wrapFeed, feedsTried = firstAttempts(feeds)
		var st State
		if *cacheDir != "" {
			// As with the dates: a broken file costs the history, it must not keep the exporter down.
			if st, err = loadState(*cacheDir); err != nil {
				slog.Warn("read the findings log state, starting without it", "err", err)
			}
		}
		tracker := NewTracker(*clusterName, *resolveAfter, *snapshotInterval, st)
		out := bufio.NewWriter(os.Stdout)
		logFindings = func() {
			select {
			case <-feedsTried:
			default:
				// A round without the exploited lists would be followed by a wave of changes once they arrive.
				return
			}
			events := tracker.Round(collector.Records(), time.Now())
			err := writeEvents(out, events)
			if err == nil {
				err = out.Flush()
			}
			if err != nil {
				// A pipe that is gone does not come back: restart instead of tracking what nobody reads.
				slog.Error("write the findings log", "err", err)
				os.Exit(1)
			}
			if *cacheDir != "" {
				if err := saveState(*cacheDir, tracker.State()); err != nil {
					slog.Error("write the findings log state", "err", err)
				}
			}
			if len(events) > 0 {
				n := map[string]int{}
				for _, e := range events {
					n[e.Action]++
				}
				slog.Info("wrote findings", "snapshot", n["snapshot"], "opened", n["opened"], "changed", n["changed"],
					"resolved", n["resolved"])
			}
		}
	}

	go func() {
		for {
			// A list may take at most one interval.
			if s, err := refresh(ctx, collector, list, cluster, summaries, *minSeverity, *interval); err != nil {
				slog.Error("list manifests, exposure or posture, keeping the previous snapshot", "err", err)
			} else {
				slog.Info("listed manifests", "images", len(s.Images), "image_vulnerabilities", len(s.ImageVulns),
					"relevant", len(s.Relevant), "exposures", len(s.Exposures),
					"posture_failed", len(s.Posture.Failed), "posture_controls", len(s.Posture.Severity))
				persist()
				logFindings()
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(*interval):
			}
		}
	}()

	// The feeds come from the internet, not from the API server: a plain client, not the in-cluster one.
	feedClient := &http.Client{Timeout: 5 * time.Minute}
	if *epssURL != "" {
		go feedLoop(ctx, "epss", *feedInterval, wrapFeed(func(ctx context.Context) error {
			f, err := fetchFeed(ctx, feedClient, *epssURL, parseEPSS)
			if err == nil {
				collector.SetEPSS(f, time.Now())
				slog.Info("downloaded feed", "feed", "epss", "cves", len(f.Scores), "published", f.Date)
			}
			return err
		}))
	}
	if *kevURL != "" {
		go feedLoop(ctx, "kev", *feedInterval, wrapFeed(func(ctx context.Context) error {
			f, err := fetchFeed(ctx, feedClient, *kevURL, parseKEV)
			if err == nil {
				collector.SetKEV(f, time.Now())
				slog.Info("downloaded feed", "feed", "kev", "cves", len(f.Entries), "published", f.Released)
			}
			return err
		}))
	}
	if *euvdURL != "" {
		go feedLoop(ctx, "euvd", *feedInterval, wrapFeed(func(ctx context.Context) error {
			f, err := fetchFeed(ctx, feedClient, *euvdURL, parseEUVD)
			if err == nil {
				collector.SetEUVD(f, time.Now())
				slog.Info("downloaded feed", "feed", "euvd", "cves", len(f.Entries))
			}
			return err
		}))
	}

	if *cveURL != "" {
		go func() {
			// When an ID got no date: asked again after a feed interval, not every minute.
			asked := map[string]time.Time{}
			for {
				ids := slices.DeleteFunc(collector.MissingPublished(), func(id string) bool {
					return time.Since(asked[id]) < *feedInterval
				})
				if len(ids) > 0 {
					slog.Info("looking up CVE publication dates", "cves", len(ids))
				}
				// A part at a time: its dates are served and saved before the next part, so a first round of
				// thousands of CVEs shows its progress and a restart loses one part at most.
				found, without := 0, 0
				var err error
				for part := range slices.Chunk(ids, 50) {
					var dates map[string]time.Time
					var failed []string
					dates, failed, err = lookupRound(ctx, part,
						func(ctx context.Context, id string) (time.Time, time.Duration, error) {
							return fetchPublished(ctx, feedClient, *cveURL+id)
						})
					collector.AddPublished(dates, err == nil, time.Now())
					for _, id := range failed {
						asked[id] = time.Now()
					}
					persist()
					found, without = found+len(dates), without+len(failed)
					if err != nil || ctx.Err() != nil {
						break
					}
				}
				if len(ids) == 0 {
					collector.AddPublished(nil, true, time.Now())
				}
				if err != nil {
					slog.Error("look up CVE publication dates, trying again later", "err", err)
				}
				if len(ids) > 0 {
					slog.Info("looked up CVE publication dates", "found", found, "without_date", without,
						"asked", len(ids))
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Minute):
				}
			}
		}()
	}

	if *frameworksURL != "" {
		go feedLoop(ctx, "frameworks", *feedInterval, func(ctx context.Context) error {
			f, err := fetchFeed(ctx, feedClient, *frameworksURL, parseFrameworks)
			if err == nil {
				collector.SetFrameworks(f, time.Now())
				slog.Info("downloaded feed", "feed", "frameworks", "controls", len(f.Names))
			}
			return err
		})
	}

	if *sectionsURL != "" {
		go feedLoop(ctx, "sections", *feedInterval, func(ctx context.Context) error {
			f, err := fetchFeed(ctx, feedClient, *sectionsURL, parseSections)
			if err == nil {
				collector.SetSections(f, time.Now())
				slog.Info("downloaded feed", "feed", "sections", "sections", len(f.Sections))
			}
			return err
		})
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("http server", "err", err)
		os.Exit(1)
	}
}

// feedLoop downloads a feed right away and then every interval; after a failure it retries within the hour and the
// previous data stays.
func feedLoop(ctx context.Context, name string, interval time.Duration, refresh func(context.Context) error) {
	for {
		err := refresh(ctx)
		if err != nil {
			slog.Error("download feed, keeping the previous data", "feed", name, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(nextFeedDelay(err, interval)):
		}
	}
}
