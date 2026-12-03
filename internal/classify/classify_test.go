package classify

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"pqc-checker/internal/probe"
	"pqc-checker/internal/trust"
)

func ok(kind probe.Kind, group uint16, ver uint16) probe.Result {
	g := probe.LookupGroup(group)
	return probe.Result{Kind: kind, OK: true, VersionNum: ver, Group: g.Name, GroupID: g.ID, PQ: g.PQ, CNSA2: g.CNSA2}
}

func fail(kind probe.Kind, alert string) probe.Result {
	return probe.Result{Kind: kind, ErrorKind: "alert", Alert: alert}
}

func TestPQCNotPreferred(t *testing.T) {
	r := map[probe.Kind]probe.Result{
		probe.KindBrowser:   ok(probe.KindBrowser, 0x001D, tls.VersionTLS13),
		probe.KindPQOnly:    ok(probe.KindPQOnly, 0x11EC, tls.VersionTLS13),
		probe.KindCNSA:      fail(probe.KindCNSA, "handshake_failure"),
		probe.KindClassical: ok(probe.KindClassical, 0x001D, tls.VersionTLS13),
	}
	as := Assess(r, trust.Public, PolicyHybrid)
	if as.Verdict != PQCNotPreferred || as.UsedPQC || !as.SupportsPQC || !as.Compliant || as.Severity != 2 {
		t.Fatalf("got %+v", as)
	}
}

func TestCNSAPolicy(t *testing.T) {
	r := map[probe.Kind]probe.Result{
		probe.KindBrowser:   ok(probe.KindBrowser, 0x11EC, tls.VersionTLS13),
		probe.KindPQOnly:    ok(probe.KindPQOnly, 0x11EC, tls.VersionTLS13),
		probe.KindCNSA:      fail(probe.KindCNSA, "handshake_failure"),
		probe.KindClassical: ok(probe.KindClassical, 0x001D, tls.VersionTLS13),
	}
	if as := Assess(r, trust.Public, PolicyHybrid); !as.Compliant || as.Severity != 0 {
		t.Errorf("hybrid policy: %+v", as)
	}
	as := Assess(r, trust.Public, PolicyCNSA2)
	if as.Compliant || as.Severity != 1 || as.Verdict != PQC {
		t.Errorf("cnsa2 policy: %+v", as)
	}
	r[probe.KindCNSA] = ok(probe.KindCNSA, 0x11ED, tls.VersionTLS13)
	if as := Assess(r, trust.Public, PolicyCNSA2); !as.Compliant || !as.CNSA2 {
		t.Errorf("cnsa2 with ML-KEM-1024: %+v", as)
	}
}

func TestInspectedIsNeverCompliant(t *testing.T) {
	r := map[probe.Kind]probe.Result{
		probe.KindBrowser: ok(probe.KindBrowser, 0x11EC, tls.VersionTLS13),
		probe.KindPQOnly:  ok(probe.KindPQOnly, 0x11EC, tls.VersionTLS13),
	}
	as := Assess(r, trust.Intercepted, PolicyHybrid)
	if as.Verdict != Inspected || as.Compliant || as.Measured != "proxy" {
		t.Fatalf("got %+v", as)
	}
}

func TestInternalTagging(t *testing.T) {
	cases := map[string]bool{
		"intranet": true, "wiki.corp": true, "jira.example.internal": true, "10.1.2.3": true,
		"printer.local": true, "app.acme.com": true, "www.google.com": false, "8.8.8.8": false,
	}
	for h, want := range cases {
		got, _ := InternalByName(h, []string{"acme.com"})
		if got != want {
			t.Errorf("InternalByName(%q) = %v, want %v", h, got, want)
		}
	}
	if got, _ := InternalByAddrs([]net.IP{net.ParseIP("100.64.1.1")}); !got {
		t.Errorf("CGNAT (ZPA) address should be internal")
	}
	if got, _ := InternalByAddrs([]net.IP{net.ParseIP("10.0.0.1"), net.ParseIP("1.1.1.1")}); got {
		t.Errorf("mixed public/private should not be internal")
	}
}

func TestPriority(t *testing.T) {
	now := time.Now()
	hi := Priority(4, 100, now, now)
	lo := Priority(4, 100, now.AddDate(0, 0, -20), now)
	if !(hi > lo && lo > 0) || Priority(0, 100, now, now) != 0 {
		t.Fatalf("priority ordering wrong: %v %v", hi, lo)
	}
}
