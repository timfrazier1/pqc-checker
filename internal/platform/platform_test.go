package platform

import (
	"reflect"
	"testing"
)

func TestCleanSuffixes(t *testing.T) {
	got := CleanSuffixes([]string{"Corp.Example.com.", "corp.example.com", "com", "lan", "", " eng.corp.example.com ",
		"10.in-addr.arpa", "bad suffix", "attlocal.net"})
	want := []string{"corp.example.com", "eng.corp.example.com", "attlocal.net"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CleanSuffixes = %v, want %v", got, want)
	}
}

func TestParseResolvConf(t *testing.T) {
	got := ParseResolvConf([]byte("# comment\nnameserver 10.0.0.1\nsearch corp.example.com eng.example.com\ndomain example.org\n"))
	want := []string{"corp.example.com", "eng.example.com", "example.org"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestParseScutilDNS(t *testing.T) {
	out := `DNS configuration

resolver #1
  search domain[0] : corp.example.com
  search domain[1] : example.com
  nameserver[0] : 10.0.0.2
  flags    : Request A records

resolver #2
  domain   : local
  options  : mdns
`
	got := ParseScutilDNS([]byte(out))
	want := []string{"corp.example.com", "example.com", "local"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestSplitSuffixList(t *testing.T) {
	got := SplitSuffixList("corp.example.com,eng.example.com example.org")
	if len(got) != 3 {
		t.Fatalf("got %v", got)
	}
}

// The OS calls must work unprivileged and never panic.
func TestLiveCallsAreSafe(t *testing.T) {
	t.Logf("DNS suffixes: %v", DNSSuffixes())
	t.Logf("report dir: %s", DefaultReportDir(t.TempDir()))
	t.Logf("env: %+v", Env(t.TempDir()))
	t.Logf("owns console: %v", OwnsConsole())
}
