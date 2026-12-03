package main

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"pqc-checker/internal/history"
	"pqc-checker/internal/hostlist"
)

// fakeHome creates a home folder with a Chrome profile (Linux layout) whose
// History lists a few sites, plus a Cookies file that must never be opened.
func fakeHome(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("integration test uses the Linux browser layout")
	}
	home := t.TempDir()
	prof := filepath.Join(home, ".config", "google-chrome", "Default")
	if err := os.MkdirAll(prof, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(prof, "History"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range []string{
		`CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER, last_visit_time INTEGER)`,
		`CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	urls := map[string]int{
		"https://www.example.invalid/secret/path?q=1": 5,
		"https://login.example.invalid/":              3,
		"https://wiki.corp/page":                      2,
		"https://localhost:8443/dev":                  9,
		"http://plain.example.invalid/":               1,
	}
	id := 0
	for u, n := range urls {
		id++
		if _, err := db.Exec(`INSERT INTO urls(id,url,title,visit_count,last_visit_time) VALUES(?,?,?,?,0)`, id, u, "SECRET TITLE", n); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			if _, err := db.Exec(`INSERT INTO visits(url,visit_time) VALUES(?,?)`, id, history.ToChromiumTime(now.Add(-time.Duration(i+1)*time.Hour))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(prof, "Cookies"), []byte("never read"), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

func findHostFile(t *testing.T, dir string) string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, "pqc-hosts-*.json"))
	if len(m) != 1 {
		t.Fatalf("expected one host file in %s, found %v", dir, m)
	}
	return m[0]
}

func TestCollectWritesPrivateHostListWithoutNetwork(t *testing.T) {
	home := fakeHome(t)
	t.Setenv("HOME", home)
	out := t.TempDir()

	// Any DNS lookup through the default resolver would be counted.
	var lookups atomic.Int32
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		lookups.Add(1)
		return nil, errors.New("network use during collect")
	}}
	t.Cleanup(func() { net.DefaultResolver = old })

	if code := run([]string{"collect", "-out", out, "-auto-internal=false"}); code != 0 {
		t.Fatalf("collect exit code %d", code)
	}
	if n := lookups.Load(); n != 0 {
		t.Fatalf("collect made %d DNS lookups", n)
	}
	p := findHostFile(t, out)
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("host file mode = %v, want 0600", st.Mode().Perm())
	}
	raw, _ := os.ReadFile(p)
	for _, leak := range []string{"secret/path", "SECRET TITLE", "q=1", home} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("host file contains %q", leak)
		}
	}
	f, warn, err := hostlist.Read(p)
	if err != nil || len(warn) > 0 {
		t.Fatalf("read back: %v %v", err, warn)
	}
	got := map[string]int{}
	for _, h := range f.Hosts {
		got[h.Host] = h.Visits
	}
	want := map[string]int{"www.example.invalid": 5, "login.example.invalid": 3, "wiki.corp": 2, "plain.example.invalid": 1}
	if len(got) != len(want) {
		t.Fatalf("hosts = %v, want %v", got, want)
	}
	for h, v := range want {
		if got[h] != v {
			t.Errorf("%s visits = %d, want %d", h, got[h], v)
		}
	}
	if f.Platform != runtime.GOOS+"/"+runtime.GOARCH || f.LookbackDays != 30 || len(f.Sources) != 1 || f.Sources[0].Hosts != 5 {
		t.Errorf("metadata = %+v", f)
	}
}

func TestScanDryRunAndFlagErrors(t *testing.T) {
	list := filepath.Join(t.TempDir(), "hosts.txt")
	if err := os.WriteFile(list, []byte("# test\nwww.example.invalid\nwiki.corp:8443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"scan", "-in", list, "-dry-run", "-skip-internal"}); code != 0 {
		t.Fatalf("dry run exit code %d", code)
	}
	for _, args := range [][]string{
		{"scan"},                                    // -in missing
		{"scan", "-in", list, "-pace", "warp"},      // unknown pace
		{"scan", "-in", list, "-concurrency", "99"}, // out of range
		{"scan", "-in", list, "extra"},              // stray argument
		{"-pace", "turbo"},                          // one-step run validates too
		{"scan", "-in", list, "-internal-only", "-skip-internal"},
		{"scan", "-in", list, "-internal-only", "-proxy", "http://proxy.example:8080"},
	} {
		if code := run(args); code != 2 {
			t.Errorf("%v: exit code %d, want 2", args, code)
		}
	}
	for _, args := range [][]string{
		{"scan", "-in", list, "-dry-run", "-internal-only"},
		{"scan", "-in", list, "-dry-run", "-internal-only", "-no-resolve", "-proxy", "none"},
	} {
		if code := run(args); code != 0 {
			t.Errorf("%v: exit code %d", args, code)
		}
	}
	if code := run([]string{"scan", "-in", filepath.Join(t.TempDir(), "missing.json")}); code != 1 {
		t.Errorf("missing input: exit code %d, want 1", code)
	}
}

// --- syscall traces (Linux, needs strace) ----------------------------------
//
// These run the real binary under strace and check the two promises of the
// split: collect makes no network connections, and scan opens no browser
// files. CI installs strace; locally the tests skip without it.

func buildBinary(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("strace checks run on Linux")
	}
	if _, err := exec.LookPath("strace"); err != nil {
		t.Skip("strace not installed")
	}
	bin := filepath.Join(t.TempDir(), "pqc-checker")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func traced(t *testing.T, bin, home, calls string, args ...string) string {
	t.Helper()
	log := filepath.Join(t.TempDir(), "strace.log")
	cmd := exec.Command("strace", append([]string{"-f", "-qq", "-e", "trace=" + calls, "-o", log, bin}, args...)...)
	cmd.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME=")
	out, err := cmd.CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "ptrace") || strings.Contains(string(out), "Operation not permitted") {
			t.Skipf("strace not permitted here: %s", out)
		}
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestTraceCollectMakesNoNetworkConnections(t *testing.T) {
	bin := buildBinary(t)
	home := fakeHome(t)
	out := t.TempDir()
	log := traced(t, bin, home, "socket,connect,sendto,sendmsg,bind",
		"collect", "-out", out)
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "AF_INET") || strings.Contains(line, "connect(") || strings.Contains(line, "sendto(") || strings.Contains(line, "sendmsg(") {
			t.Errorf("collect used the network: %s", line)
		}
	}
	findHostFile(t, out)

	// Sanity check that the trace captures network use at all: the same
	// trace of a scan must show a socket.
	list := filepath.Join(t.TempDir(), "h.txt")
	_ = os.WriteFile(list, []byte("www.example.invalid\n"), 0o600)
	scanLog := traced(t, bin, home, "socket,connect", "scan", "-in", list, "-out", t.TempDir(), "-open=false", "-proxy", "none", "-timeout", "2s")
	if !strings.Contains(scanLog, "socket(") {
		t.Errorf("trace of scan shows no socket; the network check above proves nothing:\n%s", scanLog)
	}
}

func TestTraceScanOpensNoBrowserFiles(t *testing.T) {
	bin := buildBinary(t)
	home := fakeHome(t)
	work := t.TempDir() // input and output live outside home
	list := filepath.Join(work, "hosts.txt")
	if err := os.WriteFile(list, []byte("www.example.invalid\nlogin.example.invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(work, "reports")
	log := traced(t, bin, home, "open,openat,openat2,stat,newfstatat,statx,readlink,getdents64",
		"scan", "-in", list, "-out", out, "-open=false", "-proxy", "none", "-timeout", "2s", "-no-resolve")
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, home) {
			t.Errorf("scan touched the home folder: %s", line)
		}
		for _, bad := range []string{"google-chrome", "History", "Cookies", "Login Data"} {
			if strings.Contains(line, bad) {
				t.Errorf("scan touched a browser file: %s", line)
			}
		}
	}
	if m, _ := filepath.Glob(filepath.Join(out, "pqc-report-*.html")); len(m) != 1 {
		t.Errorf("expected a report in %s, found %v", out, m)
	}
	// Sanity check: the trace does record file opens.
	if !strings.Contains(log, list) {
		t.Errorf("trace doesn't show the input file being opened; the check above proves nothing")
	}
}

func TestTraceCollectOpensOnlyHistory(t *testing.T) {
	bin := buildBinary(t)
	home := fakeHome(t)
	log := traced(t, bin, home, "open,openat,openat2", "collect", "-out", t.TempDir())
	prof := filepath.Join(home, ".config", "google-chrome", "Default")
	sawHistory := false
	for _, line := range strings.Split(log, "\n") {
		if !strings.Contains(line, prof+"/") {
			continue
		}
		if strings.Contains(line, prof+"/History\"") {
			sawHistory = true
			continue
		}
		t.Errorf("collect opened a profile file other than History: %s", line)
	}
	if !sawHistory {
		t.Errorf("trace doesn't show History being opened")
	}
}

func TestTraceInternalOnlyNeverConnectsToPublicAddresses(t *testing.T) {
	bin := buildBinary(t)
	home := t.TempDir()
	work := t.TempDir()
	list := filepath.Join(work, "hosts.txt")
	// Public IP literals, public names, and a public name that the
	// -internal-suffix below makes look internal.
	if err := os.WriteFile(list, []byte("8.8.8.8\n1.1.1.1:443\nwww.example.com\nwww.github.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, extra := range [][]string{{"-no-resolve"}, {}} {
		args := append([]string{"scan", "-in", list, "-out", filepath.Join(work, "r"), "-open=false", "-timeout", "3s",
			"-internal-only", "-internal-suffix", "github.com"}, extra...)
		log := traced(t, bin, home, "connect", args...)
		for _, line := range strings.Split(log, "\n") {
			if !strings.Contains(line, "connect(") || !strings.Contains(line, "AF_INET") {
				continue
			}
			ip := between(line, `inet_addr("`, `"`)
			if ip == "" {
				ip = between(line, `inet_pton(AF_INET6, "`, `"`)
			}
			port := between(line, "htons(", ")")
			if port == "53" {
				continue // DNS queries to the resolver are not connections to the sites
			}
			if p := net.ParseIP(ip); p == nil || !(p.IsPrivate() || p.IsLoopback()) {
				t.Errorf("internal-only scan %v connected to a public address: %s", extra, line)
			}
		}
	}
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	if j := strings.Index(s, b); j >= 0 {
		return s[:j]
	}
	return ""
}
