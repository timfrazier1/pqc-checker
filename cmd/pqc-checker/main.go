// PQC Checker evaluates the sites in the current user's browser history for
// post-quantum (ML-KEM hybrid) TLS key exchange and writes an HTML report.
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
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"time"

	"pqc-checker/internal/browsers"
	"pqc-checker/internal/classify"
	"pqc-checker/internal/history"
	"pqc-checker/internal/platform"
	"pqc-checker/internal/probe"
	"pqc-checker/internal/report"
	"pqc-checker/internal/safefs"
	"pqc-checker/internal/scan"
	"pqc-checker/internal/trust"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "0.2.0-dev"

type options struct {
	days           int
	top            int
	out            string
	open           bool
	json, csv      bool
	policy         string
	internalSuffix string
	exclude        string
	browsers       string
	proxy          string
	concurrency    int
	timeout        time.Duration
	listSources    bool
	noProbe        bool
	showVersion    bool
	noResolve      bool
	autoInternal   bool
}

func main() {
	code := run()
	// Double-clicked in Windows Explorer: the console window closes as soon
	// as the program exits, so keep it open until the user has read it.
	if platform.OwnsConsole() {
		fmt.Print("\nPress Enter to close this window.")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	os.Exit(code)
}

func run() int {
	var o options
	fs := flag.NewFlagSet("pqc-checker", flag.ContinueOnError)
	fs.IntVar(&o.days, "days", 30, "lookback window in days")
	fs.IntVar(&o.top, "top", 300, "evaluate the N most-visited hosts (0 = all)")
	fs.StringVar(&o.out, "out", "", "report folder (default "+defaultOutHelp()+")")
	fs.BoolVar(&o.open, "open", true, "open the HTML report when done (use -open=false to skip)")
	fs.BoolVar(&o.json, "json", false, "also write a JSON report")
	fs.BoolVar(&o.csv, "csv", false, "also write a CSV report")
	fs.StringVar(&o.policy, "policy", classify.PolicyHybrid, "compliance policy: hybrid | cnsa2")
	fs.StringVar(&o.internalSuffix, "internal-suffix", "", "extra internal DNS suffixes, comma-separated (e.g. corp.example.com)")
	fs.BoolVar(&o.autoInternal, "auto-internal", true, "also treat this computer's DNS search suffixes as internal (-auto-internal=false to skip)")
	fs.StringVar(&o.exclude, "exclude", "", "hosts to skip, comma-separated (exact, *.domain or .domain)")
	fs.StringVar(&o.browsers, "browsers", "", "limit to browsers, comma-separated: "+strings.Join(browsers.Families(browsers.Known(browsers.Env{Home: "/"})), ","))
	fs.StringVar(&o.proxy, "proxy", "auto", "proxy: auto | none | http://host:port")
	fs.IntVar(&o.concurrency, "concurrency", 16, "hosts probed in parallel")
	fs.DurationVar(&o.timeout, "timeout", 8*time.Second, "per-handshake timeout")
	fs.BoolVar(&o.listSources, "list-sources", false, "list the history files that would be read, then exit (reads nothing)")
	fs.BoolVar(&o.noProbe, "no-probe", false, "only list visited hosts; make no network connections")
	fs.BoolVar(&o.noResolve, "no-resolve", false, "don't use DNS to tag internal hosts")
	fs.BoolVar(&o.showVersion, "version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "PQC Checker %s - checks the sites in your browser history for post-quantum TLS key exchange.\n\n", version)
		fmt.Fprintln(os.Stderr, "Usage: pqc-checker [flags]")
		fmt.Fprintln(os.Stderr, "\nReads ONLY browser history (never cookies or passwords). Runs as the current user; no admin needed.")
		fmt.Fprintln(os.Stderr, "\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if o.showVersion {
		fmt.Println("pqc-checker", version)
		return 0
	}
	if o.policy != classify.PolicyHybrid && o.policy != classify.PolicyCNSA2 {
		fmt.Fprintln(os.Stderr, "error: -policy must be hybrid or cnsa2")
		return 2
	}
	if o.days < 1 || o.days > 3650 {
		fmt.Fprintln(os.Stderr, "error: -days must be between 1 and 3650")
		return 2
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: cannot determine home directory:", err)
		return 1
	}
	env := platform.Env(home)
	if err := safefs.Init(env.Home, env.LocalAppData, env.RoamingAppData); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	home = safefs.Home

	only := map[string]bool{}
	for _, b := range splitCSV(o.browsers) {
		only[strings.ToLower(b)] = true
	}
	profiles, problems := browsers.Discover(browsers.Env{Home: home, LocalAppData: env.LocalAppData, RoamingAppData: env.RoamingAppData}, only)

	if o.listSources {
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	start := time.Now()

	fmt.Printf("PQC Checker %s\n", version)
	fmt.Printf("Reading browser history (last %d days) - history only, never cookies or passwords.\n", o.days)

	tmp, cleanup, err := safefs.NewTempDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer cleanup()
	go func() { <-ctx.Done(); cleanup() }()

	since := start.AddDate(0, 0, -o.days)
	merger := history.NewMerger()
	var sources []report.SourceSummary
	for i, p := range profiles {
		s := report.SourceSummary{Label: p.Label()}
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
		s := report.SourceSummary{Label: pr.Label()}
		s.Error, s.Denied = describeReadErr(pr.Err)
		fmt.Printf("  ! %-30s %s\n", pr.Label(), s.Error)
		sources = append(sources, s)
	}
	if len(profiles) == 0 && len(problems) == 0 {
		fmt.Println("  No supported browser profiles were found for this user.")
	}
	printDeniedHelp(problemsDenied(problems, sources))

	internalSuffixes := splitCSV(o.internalSuffix)
	if o.autoInternal {
		if auto := platform.DNSSuffixes(); len(auto) > 0 {
			fmt.Printf("Treating this computer's DNS suffixes as internal: %s\n", strings.Join(auto, ", "))
			internalSuffixes = append(internalSuffixes, auto...)
		}
	}

	sel := merger.Select(o.top, splitCSV(o.exclude))
	fmt.Printf("Found %d unique sites; evaluating %d.\n", sel.TotalUnique, len(sel.Hosts))

	pc, err := probe.DetectProxy(o.proxy)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}

	var results []scan.Result
	if o.noProbe {
		for _, h := range sel.Hosts {
			r := scan.Result{Host: h.Host, Port: h.Port, Visits: h.Visits, LastVisit: h.LastVisit, Sources: h.Sources, HTTPOnly: h.HTTPOnly}
			r.Internal, r.InternalReason = classify.InternalByName(h.Host, internalSuffixes)
			r.Assessment = classify.Assessment{Verdict: classify.Unreachable, Label: "Not tested", Measured: "none", Hint: "Run without -no-probe to test this site."}
			r.Trust.Status = trust.Unknown
			results = append(results, r)
		}
	} else if len(sel.Hosts) > 0 {
		fmt.Printf("Testing TLS key exchange (network: %s)…\n", pc.Display)
		results = scan.Run(ctx, sel.Hosts, scan.Options{
			Concurrency:     o.concurrency,
			Timeout:         o.timeout,
			Policy:          o.policy,
			InternalSuffix:  internalSuffixes,
			Dialer:          pc.NewDialer(o.timeout),
			Trust:           trust.New(),
			Now:             start,
			ResolveInternal: !o.noResolve,
			Progress: func(done, total int, host string) {
				fmt.Printf("\r  %3d/%d  %-60s", done, total, trunc(host, 60))
			},
		})
		fmt.Printf("\r%-80s\r", "")
		if ctx.Err() != nil {
			fmt.Println("Interrupted - writing a partial report.")
		}
	}
	scan.SortForReport(results)

	data := report.New(report.Meta{
		Tool: "PQC Checker", Version: version, GeneratedAt: start,
		LookbackDays: o.days, TopN: o.top, Policy: o.policy, Proxy: pc.Display,
		Platform: runtime.GOOS + "/" + runtime.GOARCH, Sources: sources, InternalSuffixes: internalSuffixes,
		TotalUnique: sel.TotalUnique, SkippedLocal: sel.SkippedLocal, SkippedExcl: sel.SkippedExcl,
		Truncated: sel.TruncatedTopN, DurationSec: time.Since(start).Seconds(), ProbesEnabled: !o.noProbe,
	}, results)

	outDir := o.out
	if outDir == "" {
		outDir = platform.DefaultReportDir(home)
	}
	base := "pqc-report-" + start.Format("2006-01-02-150405")
	htmlPath, extra, err := report.WriteFiles(outDir, base, data, o.json, o.csv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error writing report:", err)
		return 1
	}
	printSummary(results)
	fmt.Println("\nReport:", htmlPath)
	for _, p := range extra {
		fmt.Println("       ", p)
	}
	if o.open {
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
	for _, v := range []string{classify.PQC, classify.PQCNotPreferred, classify.Classical, classify.LegacyTLS, classify.PQBreaks, classify.Inspected, classify.Unreachable} {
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
func problemsDenied(problems []browsers.Problem, sources []report.SourceSummary) []string {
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

func defaultOutHelp() string {
	if runtime.GOOS == "windows" {
		return `Documents\PQC Checker Reports`
	}
	return "~/PQC Checker Reports"
}
