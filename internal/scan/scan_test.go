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
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"pqc-checker/internal/classify"
	"pqc-checker/internal/history"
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
	}{
		{name: "pq preferred", host: "pq.example.com", ca: publicCA,
			curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			wantV:  classify.PQC, wantUsed: true, wantSupp: true, wantTrust: trust.Public, wantGroup: "X25519MLKEM768"},
		{name: "cnsa grade", host: "cnsa.example.com", ca: publicCA,
			curves: []tls.CurveID{tls.X25519MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519},
			wantV:  classify.PQC, wantUsed: true, wantSupp: true, wantCNSA: true, wantTrust: trust.Public},
		{name: "classical only", host: "old.example.com", ca: publicCA,
			curves: []tls.CurveID{tls.X25519, tls.CurveP256},
			wantV:  classify.Classical, wantTrust: trust.Public, wantGroup: "X25519"},
		{name: "hrr to p256", host: "p256.example.com", ca: publicCA,
			curves: []tls.CurveID{tls.CurveP256},
			wantV:  classify.Classical, wantTrust: trust.Public, wantHRR: true, wantGroup: "P-256"},
		{name: "tls12 only", host: "legacy.example.com", ca: publicCA,
			curves: []tls.CurveID{tls.X25519}, maxVersion: tls.VersionTLS12,
			wantV: classify.LegacyTLS, wantTrust: trust.Public},
		{name: "pq breaks middlebox", host: "mbox.example.com", ca: publicCA,
			curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, dropBig: 700,
			wantV: classify.PQBreaks, wantTrust: trust.Public},
		{name: "intercepted", host: "saas.example.com", ca: corpCA,
			curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
			wantV:  classify.Inspected, wantUsed: true, wantSupp: true, wantTrust: trust.Intercepted},
		{name: "internal pki", host: "wiki.corp", ca: corpCA,
			curves: []tls.CurveID{tls.X25519},
			wantV:  classify.Classical, wantTrust: trust.InternalPKI},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &tls.Config{
				Certificates:     []tls.Certificate{tc.ca.leaf(t, tc.host)},
				CurvePreferences: tc.curves,
				MaxVersion:       tc.maxVersion,
			}
			s := startServer(t, cfg, tc.dropBig)
			res := Run(context.Background(),
				[]history.Host{{Host: tc.host, Port: 443, Visits: 3, LastVisit: time.Now()}},
				Options{Concurrency: 1, Timeout: 3 * time.Second, Policy: classify.PolicyHybrid,
					Dialer: fixedDialer{s.ln.Addr().String()}, Trust: ev, InternalSuffix: tc.internal})
			r := res[0]
			as := r.Assessment
			a := r.Probes[probe.KindBrowser]
			if as.Verdict != tc.wantV {
				t.Errorf("verdict = %s, want %s (A=%+v)", as.Verdict, tc.wantV, a)
			}
			if as.UsedPQC != tc.wantUsed || as.SupportsPQC != tc.wantSupp || as.CNSA2 != tc.wantCNSA {
				t.Errorf("used/supports/cnsa = %v/%v/%v, want %v/%v/%v", as.UsedPQC, as.SupportsPQC, as.CNSA2, tc.wantUsed, tc.wantSupp, tc.wantCNSA)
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
		})
	}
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
