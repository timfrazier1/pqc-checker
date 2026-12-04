package hostlist

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"pqc-checker/internal/history"
)

func TestWriteReadRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "hosts.json")
	in := File{
		Tool: "PQC Checker", Version: "test", CollectedAt: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC),
		Platform: "darwin/arm64", LookbackDays: 30, TopN: 300,
		Sources:          []Source{{Label: "Google Chrome · Default", Hosts: 2}, {Label: "Island", Error: "blocked", Denied: true}},
		InternalSuffixes: []string{"corp.example.com"},
		TotalUnique:      3, SkippedLocal: 1,
		Hosts: []history.Host{
			{Host: "www.example.com", Port: 443, Visits: 7, LastVisit: time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC), Sources: []string{"Google Chrome · Default"}},
			{Host: "app.corp.example.com", Port: 8443, Visits: 2},
		},
	}
	if err := Write(p, in); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v, want 0600", st.Mode().Perm())
		}
	}
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".pqc-hosts-*")); len(m) != 0 {
		t.Errorf("temp files left behind: %v", m)
	}
	out, warn, err := Read(p)
	if err != nil || len(warn) != 0 {
		t.Fatalf("read: %v %v", err, warn)
	}
	if out.Format != Format || out.FromText || out.Platform != in.Platform || len(out.Hosts) != 2 ||
		out.Hosts[0].Visits != 7 || out.Hosts[1].Port != 8443 || !out.Sources[1].Denied || out.InternalSuffixes[0] != "corp.example.com" {
		t.Errorf("round trip = %+v", out)
	}
}

func TestJSONValidation(t *testing.T) {
	bad := map[string]string{
		"wrong format": `{"format":"something-else","schemaVersion":1,"hosts":[]}`,
		"future":       `{"format":"pqc-checker-hosts","schemaVersion":99,"hosts":[]}`,
		"broken":       `{"format":"pqc-checker-hosts",`,
	}
	for name, s := range bad {
		if _, _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Edited by hand: bad entries are dropped with warnings, duplicates merged.
	f, warn, err := Parse([]byte(`{"format":"pqc-checker-hosts","schemaVersion":1,"hosts":[
		{"host":"Good.Example.COM","port":443,"visits":3},
		{"host":"good.example.com","port":443,"visits":1},
		{"host":"bad host!","port":443},
		{"host":"localhost","port":443},
		{"host":"x.example.com","port":70000},
		{"host":"y.example.com","visits":-4}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Hosts) != 2 || f.Hosts[0].Host != "good.example.com" || f.Hosts[1].Port != 443 || f.Hosts[1].Visits != 0 {
		t.Errorf("hosts = %+v", f.Hosts)
	}
	if len(warn) != 3 {
		t.Errorf("warnings = %v", warn)
	}
}

func TestTextList(t *testing.T) {
	src := "\xef\xbb\xbf# exported from proxy logs\n" +
		"www.example.com\n" +
		"  API.Example.com:8443   # comment\n" +
		"https://portal.example.org/login?next=/x\n" +
		"http://plain.example.net/\n" +
		"[2001:db8::1]:443\n" +
		"2001:db8::2\n" +
		"10.0.0.5\n" +
		"bücher.example\n" +
		"mail.example.com,1234,ignored-columns\n" +
		"www.example.com\n" + // duplicate
		"\n" +
		"not_a_host!\n" +
		"localhost\n" +
		"ftp://files.example.com/\n" +
		"x.example.com:abc\n"
	f, warn, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, h := range f.Hosts {
		got = append(got, h.Host+":"+strconv.Itoa(h.Port))
	}
	want := []string{
		"www.example.com:443", "api.example.com:8443", "portal.example.org:443", "plain.example.net:443",
		"2001:db8::1:443", "2001:db8::2:443", "10.0.0.5:443", "xn--bcher-kva.example:443", "mail.example.com:443",
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("hosts:\n got %v\nwant %v", got, want)
	}
	if !f.FromText || f.TotalUnique != len(want) {
		t.Errorf("FromText=%v TotalUnique=%d", f.FromText, f.TotalUnique)
	}
	if len(warn) != 4 {
		t.Errorf("warnings = %d: %v", len(warn), warn)
	}
	for _, w := range warn {
		if !strings.HasPrefix(w, "line ") {
			t.Errorf("warning without line number: %q", w)
		}
	}
}

func TestSizeLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.txt")
	fh, _ := os.Create(p)
	_ = fh.Truncate(MaxFileSize + 10)
	fh.Close()
	if _, _, err := Read(p); err == nil {
		t.Fatal("oversized file accepted")
	}
}
