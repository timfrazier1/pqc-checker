package scan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"pqc-checker/internal/classify"
	"pqc-checker/internal/history"
	"pqc-checker/internal/pace"
	"pqc-checker/internal/probe"
	"pqc-checker/internal/trust"
)

// --- test PKI ---------------------------------------------------------------

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn, Organization: []string{cn}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{cert: c, key: key}
}

func (ca *testCA) leaf(t *testing.T, host string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
}

// --- test servers -----------------------------------------------------------

type server struct {
	ln  net.Listener
	cfg *tls.Config
	// dropBigHello closes connections whose first TLS record exceeds this size
	// (simulates a middlebox that can't handle large PQ ClientHellos).
	dropBigHello int
}

func startServer(t *testing.T, cfg *tls.Config, dropBig int) *server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{ln: ln, cfg: cfg, dropBigHello: dropBig}
	go s.serve()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if s.dropBigHello > 0 {
				hdr := make([]byte, 5)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				if int(hdr[3])<<8|int(hdr[4]) > s.dropBigHello {
					return // reset
				}
				c = &prefixConn{Conn: c, r: io.MultiReader(bytes.NewReader(hdr), c)}
			}
			tc := tls.Server(c, s.cfg)
			_ = tc.Handshake()
		}(c)
	}
}

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) { return p.r.Read(b) }

// fixedDialer sends every connection to one local server.
type fixedDialer struct{ addr string }

func (f fixedDialer) DialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, f.addr)
}

// --- the test matrix --------------------------------------------------------

func TestVerdictMatrix(t *testing.T) {
	publicCA := newCA(t, "Test Public Root")
	corpCA := newCA(t, "Zscaler Root CA")
	pub := x509.NewCertPool()
	pub.AddCert(publicCA.cert)
	sys := x509.NewCertPool()
	sys.AddCert(publicCA.cert)
	sys.AddCert(corpCA.cert)
	ev := &trust.Evaluator{Public: pub, System: sys, Now: time.Now}

	cases := []struct {
		name       string
		host       string
		ca         *testCA
		curves     []tls.CurveID
		maxVersion uint16
		dropBig    int
		wantV      string
		wantUsed   bool
		wantSupp   bool
		wantCNSA   bool
		wantTrust  string
		wantHRR    bool
		wantGroup  string
		internal   []string
		// handshakes with only the needed probes (hybrid policy)
		wantEssential int
	}{
		{name: "pq preferred", host: "pq.example.com", ca: publicCA,
			curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			wantV:  classify.PQC, wantUsed: true, wantSupp: true, wantTrust: trust.Public, wantGroup: "X25519MLKEM768", wantEssential: 1},
		{name: "cnsa grade", host: "cnsa.example.com", ca: publicCA,
			curves: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519},
			wantV:  classify.PQC, wantUsed: true, wantSupp: true, wantCNSA: true, wantTrust: trust.Public, wantEssential: 1},
		{name: "classical only", host: "old.example.com", ca: publicCA,
			curves: []tls.CurveID{tls.X25519, tls.CurveP256},
			wantV:  classify.Classical, wantTrust: trust.Public, wantGroup: "X25519", wantEssential: 2},
		{name: "hrr to p256", host: "p256.example.com", ca: publicCA,
			curves: []tls.CurveID{tls.CurveP256},
			wantV:  classify.Classical, wantTrust: trust.Public, wantHRR: true, wantGroup: "P-256", wantEssential: 2},
		{name: "tls12 only", host: "legacy.example.com", ca: publicCA,
			curves: []tls.CurveID{tls.X25519}, maxVersion: tls.VersionTLS12,
			wantV: classify.LegacyTLS, wantTrust: trust.Public, wantEssential: 1},
		{name: "pq breaks middlebox", host: "mbox.example.com", ca: publicCA,
			curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, dropBig: 700,
			wantV: classify.PQBreaks, wantTrust: trust.Public, wantEssential: 3},
		{name: "intercepted", host: "saas.example.com", ca: corpCA,
			curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			wantV:  classify.Inspected, wantUsed: true, wantSupp: true, wantTrust: trust.Intercepted, wantEssential: 1},
		{name: "internal pki", host: "wiki.corp", ca: corpCA,
			curves: []tls.CurveID{tls.X25519},
			wantV:  classify.Classical, wantTrust: trust.InternalPKI, wantEssential: 2},
	}
	fast, _ := pace.Lookup(pace.Fast)
	gentle, _ := pace.Lookup(pace.Gentle)
	gentle.Rate, gentle.DomainGap = 0, 0 // same probe logic, no waiting in tests
	modes := []struct {
		name   string
		pace   pace.Profile
		policy string
	}{
		{"full", fast, classify.PolicyHybrid},
		{"essential", gentle, classify.PolicyHybrid},
		{"essential-cnsa2", gentle, classify.PolicyCNSA2},
	}
	for _, tc := range cases {
		for _, m := range modes {
			t.Run(tc.name+"/"+m.name, func(t *testing.T) {
				cfg := &tls.Config{
					Certificates:     []tls.Certificate{tc.ca.leaf(t, tc.host)},
					CurvePreferences: tc.curves,
					MaxVersion:       tc.maxVersion,
				}
				s := startServer(t, cfg, tc.dropBig)
				res := Run(context.Background(),
					[]history.Host{{Host: tc.host, Port: 443, Visits: 3, LastVisit: time.Now()}},
					Options{Pace: m.pace, Concurrency: 1, Timeout: 3 * time.Second, Policy: m.policy,
						Dialer: fixedDialer{s.ln.Addr().String()}, Trust: ev, InternalSuffix: tc.internal})
				r := res[0]
				as := r.Assessment
				a := r.Probes[probe.KindBrowser]
				// The verdict must not depend on the pace.
				if as.Verdict != tc.wantV {
					t.Errorf("verdict = %s, want %s (A=%+v)", as.Verdict, tc.wantV, a)
				}
				wantCNSA, wantUntested := tc.wantCNSA, false
				if m.name == "essential" && !(a.OK && a.CNSA2) && as.Measured == "site" && as.Verdict != classify.LegacyTLS {
					wantCNSA, wantUntested = false, true // C isn't run for the hybrid policy
				}
				if as.UsedPQC != tc.wantUsed || as.SupportsPQC != tc.wantSupp || as.CNSA2 != wantCNSA {
					t.Errorf("used/supports/cnsa = %v/%v/%v, want %v/%v/%v", as.UsedPQC, as.SupportsPQC, as.CNSA2, tc.wantUsed, tc.wantSupp, wantCNSA)
				}
				if as.CNSAUntested != wantUntested {
					t.Errorf("cnsaUntested = %v, want %v", as.CNSAUntested, wantUntested)
				}
				if r.Trust.Status != tc.wantTrust {
					t.Errorf("trust = %s (%s), want %s", r.Trust.Status, r.Trust.Detail, tc.wantTrust)
				}
				if tc.wantHRR && !a.HRR {
					t.Errorf("expected HelloRetryRequest to be detected")
				}
				if tc.wantGroup != "" && a.Group != tc.wantGroup {
					t.Errorf("group = %q, want %q", a.Group, tc.wantGroup)
				}
				if tc.wantTrust == trust.Intercepted && r.Trust.Vendor != "Zscaler" {
					t.Errorf("vendor = %q, want Zscaler", r.Trust.Vendor)
				}
				switch m.name {
				case "full":
					if len(r.Probes) != 4 {
						t.Errorf("full probes ran %d handshakes, want 4", len(r.Probes))
					}
				case "essential":
					if len(r.Probes) != tc.wantEssential {
						t.Errorf("essential probes ran %d handshakes (%v), want %d", len(r.Probes), kinds(r), tc.wantEssential)
					}
				}
			})
		}
	}
}

func kinds(r Result) []probe.Kind {
	var k []probe.Kind
	for _, x := range probe.AllKinds {
		if r.Probes[x] != nil {
			k = append(k, x)
		}
	}
	return k
}

func TestUnreachable(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // nothing listening => refused
	res := Run(context.Background(), []history.Host{{Host: "gone.example.com", Port: 443}},
		Options{Concurrency: 1, Timeout: 2 * time.Second, Dialer: fixedDialer{addr}, Trust: trust.New()})
	if v := res[0].Assessment.Verdict; v != classify.Unreachable {
		t.Fatalf("verdict = %s", v)
	}
	if k := res[0].Probes[probe.KindBrowser].ErrorKind; k != "refused" {
		t.Errorf("error kind = %s", k)
	}
}

// trackingDialer records how many connections per registrable domain are
// open at once, holding each one a little to widen any overlap.
type trackingDialer struct {
	inner    fixedDialer
	mu       sync.Mutex
	open     map[string]int
	maxOpen  map[string]int
	total    int
	holdTime time.Duration
}

type trackedConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *trackedConn) Close() error { c.once.Do(c.done); return c.Conn.Close() }

func (d *trackingDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	dom := pace.Domain(host)
	d.mu.Lock()
	d.open[dom]++
	d.total++
	if d.open[dom] > d.maxOpen[dom] {
		d.maxOpen[dom] = d.open[dom]
	}
	d.mu.Unlock()
	time.Sleep(d.holdTime)
	c, err := d.inner.DialContext(ctx, network, addr)
	release := func() { d.mu.Lock(); d.open[dom]--; d.mu.Unlock() }
	if err != nil {
		release()
		return nil, err
	}
	return &trackedConn{Conn: c, done: release}, nil
}

func TestOneSitePerDomainAtATime(t *testing.T) {
	ca := newCA(t, "Test Root")
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	var hosts []history.Host
	for i := 0; i < 6; i++ {
		hosts = append(hosts, history.Host{Host: fmt.Sprintf("s%d.vendor.com", i), Port: 443},
			history.Host{Host: fmt.Sprintf("s%d.other.org", i), Port: 443})
	}
	// One server with a wildcard-free cert: trust fails but handshakes complete.
	s := startServer(t, &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, "x.test")}, CurvePreferences: []tls.CurveID{tls.X25519}}, 0)
	run := func(exclusive bool) *trackingDialer {
		d := &trackingDialer{inner: fixedDialer{s.ln.Addr().String()}, open: map[string]int{}, maxOpen: map[string]int{}, holdTime: 25 * time.Millisecond}
		res := Run(context.Background(), hosts, Options{
			Pace: pace.Profile{Concurrency: 4, Exclusive: exclusive}, Timeout: 3 * time.Second,
			Dialer: d, Trust: &trust.Evaluator{Public: pool, System: pool, Now: time.Now},
		})
		for _, r := range res {
			if r.Host == "" || r.Assessment.Verdict == "" {
				t.Fatalf("missing result: %+v", r)
			}
		}
		return d
	}
	ex := run(true)
	for dom, n := range ex.maxOpen {
		if n > 1 {
			t.Errorf("exclusive: %d connections to %s at once", n, dom)
		}
	}
	// Control: without exclusivity the same workload does overlap, so the
	// check above is meaningful.
	free := run(false)
	if free.maxOpen["vendor.com"] < 2 && free.maxOpen["other.org"] < 2 {
		t.Errorf("control run never overlapped (%v); test can't detect a regression", free.maxOpen)
	}
}

func TestSkipInternalAndInterrupted(t *testing.T) {
	d := &trackingDialer{inner: fixedDialer{"127.0.0.1:1"}, open: map[string]int{}, maxOpen: map[string]int{}}
	res := Run(context.Background(), []history.Host{{Host: "wiki.corp", Port: 443}},
		Options{SkipInternal: true, Timeout: time.Second, Dialer: d, Trust: trust.New()})
	if !res[0].Skipped || len(res[0].Probes) != 0 || d.total != 0 || res[0].Assessment.Verdict != classify.NotTested {
		t.Errorf("internal host not skipped: %+v (dials %d)", res[0], d.total)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res = Run(ctx, []history.Host{{Host: "a.example.com", Port: 443, Visits: 2}, {Host: "b.example.org", Port: 443}},
		Options{Timeout: time.Second, Dialer: d, Trust: trust.New()})
	for _, r := range res {
		if r.Host == "" || r.Assessment.Verdict != classify.NotTested {
			t.Errorf("interrupted run result = %+v", r)
		}
	}
	if res[0].Visits != 2 {
		t.Errorf("not-started result lost its history data")
	}
}

func TestInternalOnly(t *testing.T) {
	ca := newCA(t, "ACME Issuing CA")
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	s := startServer(t, &tls.Config{Certificates: []tls.Certificate{ca.leaf(t, "wiki.corp")}, CurvePreferences: []tls.CurveID{tls.X25519}}, 0)
	addr := s.ln.Addr().(*net.TCPAddr)

	lookup := func(_ context.Context, host string) ([]net.IPAddr, error) {
		m := map[string]string{
			"wiki.corp":       "127.0.0.1",    // internal by name
			"jira.acme.com":   "127.0.0.1",    // ordinary name, private address (split DNS)
			"www.acme.com":    "203.0.113.10", // internal by -internal-suffix, but public
			"www.example.com": "93.184.215.14",
		}
		if ip, ok := m[host]; ok {
			return []net.IPAddr{{IP: net.ParseIP(ip)}}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	var dials []string
	var mu sync.Mutex
	nd := &net.Dialer{}
	guard := probe.GuardDialer{
		Allowed: classify.IsInternalIP,
		Lookup:  lookup,
		Dial: func(ctx context.Context, network, a string) (net.Conn, error) {
			mu.Lock()
			dials = append(dials, a)
			mu.Unlock()
			return nd.DialContext(ctx, network, addr.String()) // every allowed dial goes to the test server
		},
	}
	hosts := []history.Host{{Host: "wiki.corp", Port: 443}, {Host: "jira.acme.com", Port: 443}, {Host: "www.acme.com", Port: 443}, {Host: "www.example.com", Port: 443}, {Host: "8.8.8.8", Port: 443}}

	for _, resolve := range []bool{true, false} {
		dials = nil
		res := Run(context.Background(), hosts, Options{
			InternalOnly: true, ResolveInternal: resolve, Lookup: lookup, InternalSuffix: []string{"acme.com"},
			Timeout: 3 * time.Second, Dialer: guard, Trust: &trust.Evaluator{Public: x509.NewCertPool(), System: pool, Now: time.Now},
		})
		got := map[string]Result{}
		for _, r := range res {
			got[r.Host] = r
		}
		if r := got["wiki.corp"]; r.Skipped || r.Assessment.Verdict != classify.Classical {
			t.Errorf("resolve=%v wiki.corp: skipped=%v verdict=%s", resolve, r.Skipped, r.Assessment.Verdict)
		}
		// jira.acme.com is internal by -internal-suffix either way and resolves privately.
		if r := got["jira.acme.com"]; r.Skipped {
			t.Errorf("resolve=%v jira.acme.com skipped", resolve)
		}
		if r := got["www.acme.com"]; !r.Skipped || r.SkipReason != SkipExternal || r.SkipDetail == "" || len(r.Probes) != 0 {
			t.Errorf("resolve=%v www.acme.com (public behind an internal suffix) = %+v", resolve, r)
		}
		for _, h := range []string{"www.example.com", "8.8.8.8"} {
			if r := got[h]; !r.Skipped || r.SkipReason != SkipExternal {
				t.Errorf("resolve=%v %s not skipped: %+v", resolve, h, r)
			}
		}
		for _, d := range dials {
			host, _, _ := net.SplitHostPort(d)
			if ip := net.ParseIP(host); ip == nil || !classify.IsInternalIP(ip) {
				t.Errorf("resolve=%v: dialed non-internal %s", resolve, d)
			}
		}
	}

	// Without a suffix, an ordinary name is internal only via DNS.
	res := Run(context.Background(), []history.Host{{Host: "jira.acme.com", Port: 443}}, Options{
		InternalOnly: true, ResolveInternal: false, Lookup: lookup, Timeout: time.Second, Dialer: guard, Trust: trust.New(),
	})
	if !res[0].Skipped {
		t.Error("with -no-resolve, a site that's only internal by address must be skipped")
	}
	res = Run(context.Background(), []history.Host{{Host: "jira.acme.com", Port: 443}}, Options{
		InternalOnly: true, ResolveInternal: true, Lookup: lookup, Timeout: 3 * time.Second, Dialer: guard,
		Trust: &trust.Evaluator{Public: x509.NewCertPool(), System: pool, Now: time.Now},
	})
	if res[0].Skipped || !res[0].Internal || res[0].InternalReason != "resolves to a private address" {
		t.Errorf("split-DNS internal site = %+v", res[0])
	}
}
