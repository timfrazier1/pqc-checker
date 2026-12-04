// PQC Checker evaluates the sites in the current user's browser history for
// post-quantum (ML-KEM hybrid) TLS key exchange and writes an HTML report.
//
// It runs in one step (read history, then test the sites) or in two:
//
//	pqc-checker collect   reads history, writes a host list; no network at all
//	pqc-checker scan      tests the sites in a host list; never opens browser files
//
// Least privilege:
//   - runs as the current user; never requests elevation;
//   - reads only each browser profile's history database (via safefs),
//     never cookies, passwords, autofill, sessions or preferences;
//   - keeps hostnames only (no full URLs, no page titles);
//   - performs TLS handshakes only (no HTTP requests, no credentials);
//   - writes only to the report folder; no telemetry.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"pqc-checker/internal/browsers"
	"pqc-checker/internal/classify"
	"pqc-checker/internal/history"
	"pqc-checker/internal/hostlist"
	"pqc-checker/internal/pace"
	"pqc-checker/internal/platform"
	"pqc-checker/internal/probe"
	"pqc-checker/internal/report"
	"pqc-checker/internal/safefs"
	"pqc-checker/internal/scan"
	"pqc-checker/internal/trust"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "0.3.0-dev"

// collectOptions select which history is read and which hosts are kept.
type collectOptions struct {
	days           int
	top            int
	browsers       string
	exclude        string
	internalSuffix string
	autoInternal   bool
	listSources    bool
}

// scanOptions control how hosts are tested.
type scanOptions struct {
	pace         string
	concurrency  int
	rate         float64
	fullProbes   bool
	policy       string
	proxy        string
	timeout      time.Duration
	noResolve    bool
	skipInternal bool
	internalOnly bool
}

// outputOptions control the report.
type outputOptions struct {
	out       string
	open      bool
	json, csv bool
}

func addCollectFlags(fs *flag.FlagSet, o *collectOptions) {
	fs.IntVar(&o.days, "days", 30, "lookback window in days")
	fs.IntVar(&o.top, "top", 300, "evaluate the N most-visited hosts (0 = all)")
	fs.StringVar(&o.browsers, "browsers", "", "limit to browsers, comma-separated: "+strings.Join(browsers.Families(browsers.Known(browsers.Env{Home: "/"})), ","))
	fs.StringVar(&o.exclude, "exclude", "", "hosts to skip, comma-separated (exact, *.domain or .domain)")
	fs.StringVar(&o.internalSuffix, "internal-suffix", "", "extra internal DNS suffixes, comma-separated (e.g. corp.example.com)")
	fs.BoolVar(&o.autoInternal, "auto-internal", true, "also treat this computer's DNS search suffixes as internal (-auto-internal=false to skip)")
	fs.BoolVar(&o.listSources, "list-sources", false, "list the history files that would be read, then exit (reads nothing)")
}

func addScanFlags(fs *flag.FlagSet, o *scanOptions) {
	fs.StringVar(&o.pace, "pace", pace.Default, "how fast to test: low | gentle | fast (see 'Pace' below)")
	fs.IntVar(&o.concurrency, "concurrency", 0, "override: sites tested in parallel (default set by -pace)")
	fs.Float64Var(&o.rate, "rate", 0, "override: max new connections per second (default set by -pace)")
	fs.BoolVar(&o.fullProbes, "full-probes", false, "run all four probes on every site (default only with -pace fast)")
	fs.StringVar(&o.policy, "policy", classify.PolicyHybrid, "compliance policy: hybrid | cnsa2")
	fs.StringVar(&o.proxy, "proxy", "auto", "proxy: auto | none | http://host:port")
	fs.DurationVar(&o.timeout, "timeout", 8*time.Second, "per-handshake timeout")
	fs.BoolVar(&o.noResolve, "no-resolve", false, "don't use DNS to tag internal hosts")
	fs.BoolVar(&o.skipInternal, "skip-internal", false, "don't test internal sites (useful when testing from outside the company network)")
	fs.BoolVar(&o.internalOnly, "internal-only", false, "test only internal sites; never connect to a public address (connects directly, no proxy)")
}

func addOutputFlags(fs *flag.FlagSet, o *outputOptions) {
	fs.StringVar(&o.out, "out", "", "report folder (default "+defaultOutHelp()+")")
	fs.BoolVar(&o.open, "open", true, "open the HTML report when done (use -open=false to skip)")
	fs.BoolVar(&o.json, "json", false, "also write a JSON report")
	fs.BoolVar(&o.csv, "csv", false, "also write a CSV report")
}

func main() {
	code := run(os.Args[1:])
	// Double-clicked in Windows Explorer: the console window closes as soon
	// as the program exits, so keep it open until the user has read it.
	if platform.OwnsConsole() {
		fmt.Print("\nPress Enter to close this window.")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	os.Exit(code)
}

func run(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "collect":
			return runCollect(args[1:])
		case "scan":
			return runScan(args[1:])
		case "help":
			printTopUsage(os.Stdout)
			return 0
		}
	}
	return runAll(args)
}

const paceHelp = `
Pace (-pace):
  low      1 site at a time, up to 1 new connection/s, one site per domain at a
           time, only the probes each verdict needs
  gentle   4 sites at a time, up to 3 new connections/s, one site per domain at a
           time, only the probes each verdict needs (default)
  fast     16 sites at a time, no rate cap, all four probes on every site
`

func printTopUsage(w io.Writer) {
	fmt.Fprintf(w, `PQC Checker %s - checks the sites in your browser history for post-quantum TLS key exchange.

Usage:
  pqc-checker [flags]              read history and test the sites in one run
  pqc-checker collect [flags]      read history and write a host list; makes no network connections
  pqc-checker scan -in FILE [flags]  test the sites in a host list; never opens browser files

Run "pqc-checker -h", "pqc-checker collect -h" or "pqc-checker scan -h" for the flags.

Reads ONLY browser history (never cookies or passwords). Runs as the current user; no admin needed.
`, version)
	fmt.Fprint(w, paceHelp)
}

func newFlagSet(name, usage string, extra string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "PQC Checker %s - checks the sites in your browser history for post-quantum TLS key exchange.\n\n", version)
		fmt.Fprintln(os.Stderr, usage)
		fmt.Fprintln(os.Stderr, "\nReads ONLY browser history (never cookies or passwords). Runs as the current user; no admin needed.")
		fmt.Fprintln(os.Stderr, "\nFlags:")
		fs.PrintDefaults()
		fmt.Fprint(os.Stderr, extra)
	}
	return fs
}

func parse(fs *flag.FlagSet, args []string) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, false
		}
		return 2, false
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected argument %q (flags go before or instead of it; see -h)\n", fs.Arg(0))
		return 2, false
	}
	return 0, true
}

func validateCollect(o collectOptions) bool {
	if o.days < 1 || o.days > 3650 {
		fmt.Fprintln(os.Stderr, "error: -days must be between 1 and 3650")
		return false
	}
	return true
}

func resolvePace(o scanOptions) (pace.Profile, bool) {
	if o.policy != classify.PolicyHybrid && o.policy != classify.PolicyCNSA2 {
		fmt.Fprintln(os.Stderr, "error: -policy must be hybrid or cnsa2")
		return pace.Profile{}, false
	}
	p, err := pace.Lookup(o.pace)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return pace.Profile{}, false
	}
	if o.concurrency < 0 || o.concurrency > 64 {
		fmt.Fprintln(os.Stderr, "error: -concurrency must be between 1 and 64")
		return pace.Profile{}, false
	}
	if o.internalOnly && o.skipInternal {
		fmt.Fprintln(os.Stderr, "error: -internal-only and -skip-internal can't be used together")
		return pace.Profile{}, false
	}
	if o.internalOnly {
		switch strings.ToLower(strings.TrimSpace(o.proxy)) {
		case "", "auto", "none", "direct", "off":
		default:
			fmt.Fprintln(os.Stderr, "error: -internal-only connects directly so it can check every destination address; it can't be combined with -proxy")
			return pace.Profile{}, false
		}
	}
	if o.rate < 0 || o.rate > 1000 {
		fmt.Fprintln(os.Stderr, "error: -rate must be between 0.1 and 1000")
		return pace.Profile{}, false
	}
	return p.Override(o.concurrency, o.rate, o.fullProbes), true
}

// ---------------------------------------------------------------------------
// One-step run: collect + scan in one process.

func runAll(args []string) int {
	var co collectOptions
	var so scanOptions
	var oo outputOptions
	var noProbe, showVersion bool
	fs := newFlagSet("pqc-checker", "Usage: pqc-checker [flags]\n       pqc-checker collect | scan  (two-step use; see pqc-checker help)", paceHelp)
	addCollectFlags(fs, &co)
	addScanFlags(fs, &so)
	addOutputFlags(fs, &oo)
	fs.BoolVar(&noProbe, "no-probe", false, "only list visited hosts; make no network connections")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	if showVersion {
		fmt.Println("pqc-checker", version)
		return 0
	}
	p, ok := resolvePace(so)
	if !ok || !validateCollect(co) {
		return 2
	}

	home, code := initBrowserAccess()
	if code != 0 {
		return code
	}
	if co.listSources {
		return listSources(home, co)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	start := time.Now()
	fmt.Printf("PQC Checker %s\n", version)

	f, code := collectHosts(ctx, home, co, start)
	if code != 0 {
		return code
	}
	fmt.Printf("Found %d unique sites; evaluating %d.\n", f.TotalUnique, len(f.Hosts))

	meta := metaFromFile(f, start)
	meta.Mode = "one-step"
	var results []scan.Result
	if noProbe {
		meta.Policy = so.policy
		meta.ProbesEnabled = false
		meta.Proxy = "not used (-no-probe)"
		for _, h := range f.Hosts {
			r := scan.Result{Host: h.Host, Port: h.Port, Visits: h.Visits, LastVisit: h.LastVisit, Sources: h.Sources, HTTPOnly: h.HTTPOnly}
			r.Internal, r.InternalReason = classify.InternalByName(h.Host, f.InternalSuffixes)
			r.Assessment = classify.NotTestedAssessment("Run without -no-probe to test this site.")
			r.Trust.Status = trust.Unknown
			results = append(results, r)
		}
	} else {
		var code int
		results, code = scanHosts(ctx, f.Hosts, f.InternalSuffixes, so, p, &meta)
		if code != 0 {
			return code
		}
	}
	return finish(home, start, meta, results, oo)
}

// ---------------------------------------------------------------------------
// collect: read history, write a host list. Makes no network connections:
// no DNS lookups, no proxy detection, no dialer.

func runCollect(args []string) int {
	var co collectOptions
	var out string
	var showVersion bool
	fs := newFlagSet("pqc-checker collect", `Usage: pqc-checker collect [flags]

Reads browser history and writes the sites to a host list file. Makes no network
connections. Review or edit the file, then test it with: pqc-checker scan -in FILE`, "")
	addCollectFlags(fs, &co)
	fs.StringVar(&out, "out", "", "folder for the host list (default "+defaultOutHelp()+")")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	if showVersion {
		fmt.Println("pqc-checker", version)
		return 0
	}
	if !validateCollect(co) {
		return 2
	}
	home, code := initBrowserAccess()
	if code != 0 {
		return code
	}
	if co.listSources {
		return listSources(home, co)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	start := time.Now()
	fmt.Printf("PQC Checker %s - collect (no network connections)\n", version)
	f, code := collectHosts(ctx, home, co, start)
	if code != 0 {
		return code
	}

	if out == "" {
		out = platform.DefaultReportDir(home)
	}
	path := filepath.Join(out, "pqc-hosts-"+start.Format("2006-01-02-150405")+".json")
	if err := hostlist.Write(path, *f); err != nil {
		fmt.Fprintln(os.Stderr, "error writing host list:", err)
		return 1
	}
	fmt.Printf("Found %d unique sites; kept %d", f.TotalUnique, len(f.Hosts))
	if f.Truncated > 0 {
		fmt.Printf(" (the %d most visited; -top changes this)", len(f.Hosts))
	}
	fmt.Println(".")
	fmt.Println("\nHost list:", path)
	fmt.Println("It lists sites you visited (hostnames only) and is readable only by you.")
	fmt.Println("Review or edit it, then test it here or from another machine:")
	prog := shellQuote(os.Args[0])
	fmt.Printf("  %s scan -in %s -dry-run    (shows what would be contacted; connects to nothing)\n", prog, shellQuote(path))
	fmt.Printf("  %s scan -in %s\n", prog, shellQuote(path))
	return 0
}

// ---------------------------------------------------------------------------
// scan: test the hosts in a list. Never discovers or opens browser files.

func runScan(args []string) int {
	var so scanOptions
	var oo outputOptions
	var in, exclude, internalSuffix string
	var dryRun, showVersion bool
	fs := newFlagSet("pqc-checker scan", `Usage: pqc-checker scan -in FILE [flags]

Tests the sites in a host list written by "pqc-checker collect", or in a text file
with one host (or host:port, or URL) per line. Never opens browser files.`, paceHelp)
	fs.StringVar(&in, "in", "", "host list to test (required)")
	fs.BoolVar(&dryRun, "dry-run", false, "show the sites that would be tested, the pace and an estimate, then exit (connects to nothing)")
	fs.StringVar(&exclude, "exclude", "", "hosts to skip, comma-separated (exact, *.domain or .domain)")
	fs.StringVar(&internalSuffix, "internal-suffix", "", "extra internal DNS suffixes, comma-separated (added to those in the host list)")
	addScanFlags(fs, &so)
	addOutputFlags(fs, &oo)
	fs.BoolVar(&showVersion, "version", false, "print version and exit")
	if code, ok := parse(fs, args); !ok {
		return code
	}
	if showVersion {
		fmt.Println("pqc-checker", version)
		return 0
	}
	if in == "" {
		fmt.Fprintln(os.Stderr, "error: -in FILE is required (create one with: pqc-checker collect)")
		return 2
	}
	p, ok := resolvePace(so)
	if !ok {
		return 2
	}
	f, warnings, err := hostlist.Read(in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	for i, w := range warnings {
		if i == 10 {
			fmt.Fprintf(os.Stderr, "warning: ... and %d more skipped entries\n", len(warnings)-10)
			break
		}
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	suffixes := append(append([]string{}, f.InternalSuffixes...), splitCSV(internalSuffix)...)
	hosts := f.Hosts[:0:0]
	for _, h := range f.Hosts {
		if history.MatchAny(h.Host, splitCSV(exclude)) {
			f.SkippedExcl++
			continue
		}
		hosts = append(hosts, h)
	}

	if dryRun {
		return printDryRun(in, f, hosts, suffixes, so, p)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot determine home directory:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	start := time.Now()
	fmt.Printf("PQC Checker %s - scan (browser files are not opened)\n", version)
	fmt.Printf("Host list: %s (%d sites", filepath.Base(in), len(hosts))
	if !f.FromText && !f.CollectedAt.IsZero() {
		fmt.Printf(", collected %s", f.CollectedAt.Local().Format("2 Jan 2006 15:04"))
	}
	fmt.Println(")")

	meta := metaFromFile(f, start)
	meta.Mode = "split"
	results, code := scanHosts(ctx, hosts, suffixes, so, p, &meta)
	if code != 0 {
		return code
	}
	return finish(home, start, meta, results, oo)
}

func printDryRun(in string, f *hostlist.File, hosts []history.Host, suffixes []string, so scanOptions, p pace.Profile) int {
	fmt.Printf("PQC Checker %s - scan dry run: nothing is contacted.\n\n", version)
	fmt.Printf("Host list: %s\n", in)
	if !f.FromText {
		fmt.Printf("Collected: %s on %s, last %d days\n", f.CollectedAt.Local().Format("2 Jan 2006 15:04"), osName(f.Platform), f.LookbackDays)
	}
	var names []string
	skipped, skippedExt, toResolve := 0, 0, 0
	if so.internalOnly {
		fmt.Println("Internal only: connects directly (no proxy) and only to private addresses (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7).")
	}
	fmt.Printf("\n  %-50s %7s  %s\n", "SITE", "VISITS", "NOTE")
	for _, h := range hosts {
		note := ""
		test := true
		isInternal, why := classify.InternalByName(h.Host, suffixes)
		switch {
		case isInternal && so.skipInternal:
			note, test = "skipped: internal", false
			skipped++
		case isInternal:
			note = "internal (" + why + ")"
			if so.internalOnly {
				note += "; contacted only if every address is private"
			}
		case so.internalOnly && so.noResolve:
			note, test = "skipped: external", false
			skippedExt++
		case so.internalOnly:
			note, test = "DNS check: tested only if every address is private", false
			toResolve++
		}
		if test {
			names = append(names, h.Host)
		}
		hp := h.Host
		if h.Port != 443 {
			hp = fmt.Sprintf("%s:%d", h.Host, h.Port)
		}
		visits := "-"
		if h.Visits > 0 {
			visits = fmt.Sprint(h.Visits)
		}
		fmt.Printf("  %-50s %7s  %s\n", trunc(hp, 50), visits, note)
	}
	fmt.Printf("\n%s would be tested", plural(len(names), "site"))
	if toResolve > 0 {
		fmt.Printf(", plus any of %d more that resolve only to private addresses", toResolve)
	}
	if skipped > 0 {
		fmt.Printf(" (%d internal skipped)", skipped)
	}
	if skippedExt > 0 {
		fmt.Printf(" (%d external skipped)", skippedExt)
	}
	if f.SkippedExcl > 0 {
		fmt.Printf(" (%d excluded)", f.SkippedExcl)
	}
	fmt.Println(".")
	fmt.Println("Pace:", p.Describe())
	switch {
	case so.internalOnly && !so.noResolve:
		fmt.Println("Also: one DNS lookup per site to find internal sites with ordinary-looking names (-no-resolve: test only sites that are internal by name).")
	case !so.noResolve && !so.skipInternal:
		fmt.Println("Also: one DNS lookup per site to tag internal sites (-no-resolve to skip).")
	}
	if top := pace.TopDomains(names, 5); len(top) > 0 {
		fmt.Println("Domains with several sites (tested one at a time at gentle/low):", strings.Join(top, ", "))
	}
	fmt.Println("Estimated time:", pace.FormatEstimate(p.Estimate(names)))
	return 0
}

// ---------------------------------------------------------------------------
// Shared steps.

// initBrowserAccess sets up safefs for reading browser history. Only the
// one-step run and collect call it; scan never does.
func initBrowserAccess() (string, int) {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot determine home directory:", err)
		return "", 1
	}
	env := platform.Env(home)
	if err := safefs.Init(env.Home, env.LocalAppData, env.RoamingAppData); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return "", 1
	}
	return safefs.Home, 0
}

func discover(home string, co collectOptions) ([]browsers.Profile, []browsers.Problem) {
	env := platform.Env(home)
	only := map[string]bool{}
	for _, b := range splitCSV(co.browsers) {
		only[strings.ToLower(b)] = true
	}
	return browsers.Discover(browsers.Env{Home: home, LocalAppData: env.LocalAppData, RoamingAppData: env.RoamingAppData}, only)
}

func listSources(home string, co collectOptions) int {
	profiles, problems := discover(home, co)
	fmt.Println("PQC Checker would read ONLY these files (nothing has been read):")
	if len(profiles) == 0 {
		fmt.Println("  (no supported browser profiles found)")
	}
	for _, p := range profiles {
		note := ""
		if p.Detected {
			note = "  (auto-detected Chromium-based browser)"
		}
		fmt.Printf("  %-32s %s%s\n", p.Label(), p.HistoryPath, note)
	}
	for _, pr := range problems {
		msg, _ := describeReadErr(pr.Err)
		fmt.Printf("  %-32s (can't be checked: %s)\n", pr.Label(), msg)
	}
	fmt.Println("\nNo other browser files (cookies, passwords, autofill, sessions, preferences) are opened.")
	printDeniedHelp(problemsDenied(problems, nil))
	return 0
}

// collectHosts reads history and selects hosts. It makes no network
// connections.
func collectHosts(ctx context.Context, home string, co collectOptions, start time.Time) (*hostlist.File, int) {
	profiles, problems := discover(home, co)
	fmt.Printf("Reading browser history (last %d days) - history only, never cookies or passwords.\n", co.days)

	tmp, cleanup, err := safefs.NewTempDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return nil, 1
	}
	defer cleanup()
	go func() { <-ctx.Done(); cleanup() }()

	since := start.AddDate(0, 0, -co.days)
	merger := history.NewMerger()
	var sources []hostlist.Source
	for i, p := range profiles {
		s := hostlist.Source{Label: p.Label()}
		cp, err := safefs.CopyToTemp(p.HistoryPath, tmp, fmt.Sprintf("p%02d", i))
		if err == nil {
			var agg map[string]*history.HostVisits
			agg, err = history.Read(p.Engine, cp, since)
			safefs.RemoveCopy(cp)
			if err == nil {
				s.Hosts = len(agg)
				merger.Add(p.Label(), agg)
			}
		}
		if err != nil {
			s.Error, s.Denied = describeReadErr(err)
			fmt.Printf("  ! %-30s %s\n", p.Label(), s.Error)
		} else {
			fmt.Printf("  ✓ %-30s %4d sites\n", p.Label(), s.Hosts)
		}
		sources = append(sources, s)
	}
	cleanup() // history copies are no longer needed
	for _, pr := range problems {
		s := hostlist.Source{Label: pr.Label()}
		s.Error, s.Denied = describeReadErr(pr.Err)
		fmt.Printf("  ! %-30s %s\n", pr.Label(), s.Error)
		sources = append(sources, s)
	}
	if len(profiles) == 0 && len(problems) == 0 {
		fmt.Println("  No supported browser profiles were found for this user.")
	}
	printDeniedHelp(problemsDenied(problems, sources))

	suffixes := splitCSV(co.internalSuffix)
	if co.autoInternal {
		// Reads local configuration only (no DNS queries).
		if auto := platform.DNSSuffixes(); len(auto) > 0 {
			fmt.Printf("Treating this computer's DNS suffixes as internal: %s\n", strings.Join(auto, ", "))
			suffixes = append(suffixes, auto...)
		}
	}

	sel := merger.Select(co.top, splitCSV(co.exclude))
	return &hostlist.File{
		Tool: "PQC Checker", Version: version, CollectedAt: start,
		Platform: runtime.GOOS + "/" + runtime.GOARCH, LookbackDays: co.days, TopN: co.top,
		Sources: sources, InternalSuffixes: suffixes,
		TotalUnique: sel.TotalUnique, SkippedLocal: sel.SkippedLocal, SkippedExcl: sel.SkippedExcl,
		Truncated: sel.TruncatedTopN, Hosts: sel.Hosts,
	}, 0
}

func metaFromFile(f *hostlist.File, start time.Time) report.Meta {
	m := report.Meta{
		Tool: "PQC Checker", Version: version, GeneratedAt: start,
		LookbackDays: f.LookbackDays, TopN: f.TopN, Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Sources: f.Sources, InternalSuffixes: f.InternalSuffixes,
		TotalUnique: f.TotalUnique, SkippedLocal: f.SkippedLocal, SkippedExcl: f.SkippedExcl,
		Truncated: f.Truncated, ProbesEnabled: true, InputText: f.FromText,
	}
	if !f.FromText {
		m.CollectedAt, m.CollectedOn = f.CollectedAt, f.Platform
	}
	return m
}

// scanHosts tests hosts at the given pace and fills the pace and network
// fields of meta. Skipped internal hosts are removed and counted.
func scanHosts(ctx context.Context, hosts []history.Host, suffixes []string, so scanOptions, p pace.Profile, meta *report.Meta) ([]scan.Result, int) {
	meta.Policy, meta.PaceName, meta.Pace = so.policy, p.Name, p.Describe()
	meta.InternalOnly = so.internalOnly
	var pc probe.ProxyConfig
	var dialer probe.Dialer
	if so.internalOnly {
		// Direct connections only: through a proxy we couldn't see or
		// check where a connection really goes.
		pc = probe.ProxyConfig{Display: "direct, internal addresses only (-internal-only)"}
		nd := &net.Dialer{Timeout: so.timeout}
		dialer = probe.GuardDialer{Allowed: classify.IsInternalIP, Dial: nd.DialContext}
	} else {
		var err error
		pc, err = probe.DetectProxy(so.proxy)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return nil, 2
		}
		dialer = pc.NewDialer(so.timeout)
	}
	meta.Proxy = pc.Display
	if len(hosts) == 0 {
		return nil, 0
	}
	names := make([]string, len(hosts))
	for i, h := range hosts {
		names[i] = h.Host
	}
	fmt.Printf("Pace: %s\n", p.Describe())
	if so.internalOnly {
		fmt.Println("Internal only: no proxy; connects only to private addresses, checked for every connection.")
	}
	fmt.Printf("Testing TLS key exchange for %d sites (network: %s), %s…\n", len(hosts), pc.Display, pace.FormatEstimate(p.Estimate(names)))
	start := time.Now()
	results := scan.Run(ctx, hosts, scan.Options{
		Pace:            p,
		Timeout:         so.timeout,
		Policy:          so.policy,
		InternalSuffix:  suffixes,
		Dialer:          dialer,
		Trust:           trust.New(),
		Now:             meta.GeneratedAt,
		ResolveInternal: !so.noResolve,
		SkipInternal:    so.skipInternal,
		InternalOnly:    so.internalOnly,
		Progress: func(done, total int, host string) {
			fmt.Printf("\r  %3d/%d  %5s  %-52s", done, total, elapsed(time.Since(start)), trunc(host, 52))
		},
	})
	fmt.Printf("\r%-80s\r", "")
	if ctx.Err() != nil {
		fmt.Println("Interrupted - writing a partial report.")
	}
	kept := results[:0]
	var publicNamedInternal []string
	for _, r := range results {
		if !r.Skipped {
			kept = append(kept, r)
			continue
		}
		switch r.SkipReason {
		case scan.SkipInternal:
			meta.SkippedInternal++
		case scan.SkipExternal:
			meta.SkippedExternal++
			if r.SkipDetail != "" {
				publicNamedInternal = append(publicNamedInternal, r.Host)
			}
		}
	}
	meta.NamedInternalPublic = publicNamedInternal
	if meta.SkippedInternal > 0 {
		fmt.Printf("Skipped %s (-skip-internal).\n", plural(meta.SkippedInternal, "internal site"))
	}
	if meta.SkippedExternal > 0 {
		fmt.Printf("Not contacted: %s (-internal-only).\n", plural(meta.SkippedExternal, "external site"))
	}
	if n := len(publicNamedInternal); n > 0 {
		show := publicNamedInternal
		if n > 5 {
			show = show[:5]
		}
		fmt.Printf("  %s looked internal by name but resolved to a public address, so not contacted: %s", plural(n, "site"), strings.Join(show, ", "))
		if n > 5 {
			fmt.Printf(", and %d more", n-5)
		}
		fmt.Println(". Check -internal-suffix and this computer's DNS suffixes.")
	}
	return kept, 0
}

func finish(home string, start time.Time, meta report.Meta, results []scan.Result, oo outputOptions) int {
	scan.SortForReport(results)
	meta.DurationSec = time.Since(start).Seconds()
	data := report.New(meta, results)
	outDir := oo.out
	if outDir == "" {
		outDir = platform.DefaultReportDir(home)
	}
	base := "pqc-report-" + start.Format("2006-01-02-150405")
	htmlPath, extra, err := report.WriteFiles(outDir, base, data, oo.json, oo.csv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error writing report:", err)
		return 1
	}
	printSummary(results)
	fmt.Println("\nReport:", htmlPath)
	for _, p := range extra {
		fmt.Println("       ", p)
	}
	if oo.open {
		openFile(htmlPath)
	}
	return 0
}

func printSummary(rs []scan.Result) {
	counts := map[string]int{}
	for _, r := range rs {
		counts[r.Assessment.Verdict]++
	}
	fmt.Println("\nSummary:")
	for _, v := range []string{classify.PQC, classify.PQCNotPreferred, classify.Classical, classify.LegacyTLS, classify.PQBreaks, classify.Inspected, classify.Unreachable, classify.NotTested} {
		if counts[v] > 0 {
			fmt.Printf("  %-30s %d\n", classify.Labels[v], counts[v])
		}
	}
}

func openFile(p string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("/usr/bin/open", p)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", p)
	default:
		cmd = exec.Command("xdg-open", p)
	}
	_ = cmd.Start()
}

// describeReadErr turns a discovery/read error into a short, user-facing
// message with the home directory redacted (reports never contain the
// username), and says whether OS privacy protection blocked access.
func describeReadErr(err error) (string, bool) {
	switch {
	case err == nil:
		return "", false
	case errors.Is(err, fs.ErrPermission):
		if runtime.GOOS == "darwin" {
			return "access blocked by macOS privacy protection", true
		}
		return "access denied by the operating system", true
	case errors.Is(err, safefs.ErrLocked):
		return safefs.ErrLocked.Error(), false
	case errors.Is(err, history.ErrUnreadableDB):
		return "history file is encrypted or not in the standard Chromium format, so it can't be read", false
	}
	return safefs.Redact(err.Error()), false
}

// problemsDenied lists the labels of browsers/profiles blocked by OS permissions.
func problemsDenied(problems []browsers.Problem, sources []hostlist.Source) []string {
	seen := map[string]bool{}
	var out []string
	add := func(l string) {
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	for _, p := range problems {
		if p.Denied {
			add(p.Label())
		}
	}
	for _, s := range sources {
		if s.Denied {
			add(s.Label)
		}
	}
	return out
}

func printDeniedHelp(denied []string) {
	if len(denied) == 0 {
		return
	}
	fmt.Printf("\nThe operating system blocked access to: %s\n", strings.Join(denied, ", "))
	if runtime.GOOS != "darwin" {
		fmt.Println("Run PQC Checker as the user who owns that browser profile, or skip it with -browsers.")
		return
	}
	fmt.Print(`macOS privacy protection decides by app and folder, not by file. It charges the
access to the terminal app you ran PQC Checker from (Terminal, iTerm, ...), even
though PQC Checker only reads the History file. To include these browsers:
  1. If macOS shows a prompt (for example "would like to access data from other
     apps"), click Allow and run PQC Checker again.
  2. If there's no prompt: System Settings > Privacy & Security > Full Disk Access,
     turn on your terminal app, run again, then turn it off. On a company-managed
     Mac this setting may be locked; ask IT.
  3. Or leave them out: e.g. -browsers chrome
`)
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func elapsed(d time.Duration) string {
	s := int(d.Seconds())
	return fmt.Sprintf("%d:%02d", s/60, s%60)
}

func osName(p string) string {
	parts := strings.SplitN(p, "/", 2)
	switch parts[0] {
	case "darwin":
		return "macOS"
	case "windows":
		return "Windows"
	case "linux":
		return "Linux"
	case "":
		return "unknown OS"
	}
	return parts[0]
}

// shellQuote quotes a path for copy-and-paste into the user's shell.
func shellQuote(p string) string {
	if !strings.ContainsAny(p, " '\"$`\\&;|()<>*?[]#~!") {
		return p
	}
	if runtime.GOOS == "windows" {
		return `"` + p + `"`
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

func defaultOutHelp() string {
	if runtime.GOOS == "windows" {
		return `Documents\PQC Checker Reports`
	}
	return "~/PQC Checker Reports"
}
