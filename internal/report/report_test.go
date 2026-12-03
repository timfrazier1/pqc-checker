package report

import (
	"bytes"
	"crypto/tls"
	"encoding/csv"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"pqc-checker/internal/classify"
	"pqc-checker/internal/probe"
	"pqc-checker/internal/scan"
	"pqc-checker/internal/trust"
)

func pr(kind probe.Kind, ok bool, group uint16, ver uint16) *probe.Result {
	r := &probe.Result{Kind: kind, OK: ok, DurationMs: 40 + int64(group%60)}
	if ok {
		g := probe.LookupGroup(group)
		r.Group, r.GroupID, r.PQ, r.CNSA2 = g.Name, g.ID, g.PQ, g.CNSA2
		r.VersionNum, r.Version = ver, probe.VersionName(ver)
		r.Cipher = "TLS_AES_128_GCM_SHA256"
		if ver < tls.VersionTLS13 {
			r.Cipher = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
		}
	} else {
		r.ErrorKind, r.Error, r.Alert = "alert", "server sent TLS alert: handshake_failure", "handshake_failure"
	}
	return r
}

// sampleResults builds a realistic synthetic result set covering every verdict.
func sampleResults(now time.Time) []scan.Result {
	type spec struct {
		host     string
		visits   int
		ago      int
		internal bool
		a, b, c  *probe.Result
		d        *probe.Result
		trust    string
		vendor   string
		issuer   string
	}
	T13, T12 := uint16(tls.VersionTLS13), uint16(tls.VersionTLS12)
	pq := func() (*probe.Result, *probe.Result, *probe.Result, *probe.Result) {
		return pr(probe.KindBrowser, true, 0x11EC, T13), pr(probe.KindPQOnly, true, 0x11EC, T13), pr(probe.KindCNSA, false, 0, 0), pr(probe.KindClassical, true, 0x1D, T13)
	}
	classical := func(g uint16) (*probe.Result, *probe.Result, *probe.Result, *probe.Result) {
		return pr(probe.KindBrowser, true, g, T13), pr(probe.KindPQOnly, false, 0, 0), pr(probe.KindCNSA, false, 0, 0), pr(probe.KindClassical, true, g, T13)
	}
	var specs []spec
	add := func(host string, visits, ago int, internal bool, trustS, issuer string, a, b, c, d *probe.Result) {
		specs = append(specs, spec{host: host, visits: visits, ago: ago, internal: internal, a: a, b: b, c: c, d: d, trust: trustS, issuer: issuer})
	}
	for i, h := range []string{"mail.google.com", "docs.google.com", "www.youtube.com", "github.com", "chatgpt.com", "claude.ai", "www.linkedin.com", "outlook.office.com", "teams.microsoft.com", "www.cloudflare.com", "app.slack.com", "www.amazon.com", "news.ycombinator.com", "www.nytimes.com", "zoom.us"} {
		a, b, c, d := pq()
		if h == "www.cloudflare.com" || h == "claude.ai" {
			c = pr(probe.KindCNSA, true, 0x11ED, T13)
		}
		add(h, 140-i*8, i%5, false, trust.Public, "WE1", a, b, c, d)
	}
	for i, h := range []string{"login.salesforce.com", "acme.my.workday.com", "portal.benefitsplus.com", "www.irs.gov", "online.citibank.com", "api.vendor-erp.com", "www.adp.com"} {
		a, b, c, d := classical(0x1D)
		if i == 2 {
			a, _, _, d = classical(0x17)
			a.HRR, a.HRRGroup = true, "P-256"
		}
		add(h, 60-i*6, i, false, trust.Public, "DigiCert Global G2 TLS RSA SHA256 2020 CA1", a, b, c, d)
	}
	{
		a, _, c, d := classical(0x1D)
		b := pr(probe.KindPQOnly, true, 0x11EC, T13)
		add("cdn.partner-portal.net", 22, 3, false, trust.Public, "Amazon RSA 2048 M02", a, b, c, d)
	}
	for i, h := range []string{"jira.corp.acme.com", "wiki.corp.acme.com", "hr.corp.acme.com", "build.corp.acme.com"} {
		a, b, c, d := classical(0x1D)
		if i == 0 {
			a, b, c, d = pq()
		}
		add(h, 90-i*15, i, true, trust.InternalPKI, "ACME Issuing CA 02", a, b, c, d)
	}
	add("timesheets.corp.acme.com", 35, 1, true, trust.InternalPKI, "ACME Issuing CA 02",
		pr(probe.KindBrowser, true, 0x17, T12), pr(probe.KindPQOnly, false, 0, 0), pr(probe.KindCNSA, false, 0, 0), pr(probe.KindClassical, true, 0x17, T12))
	add("legacy-crm.acme.com", 18, 6, false, trust.Public, "Sectigo RSA Domain Validation Secure Server CA",
		pr(probe.KindBrowser, true, 0x17, T12), pr(probe.KindPQOnly, false, 0, 0), pr(probe.KindCNSA, false, 0, 0), pr(probe.KindClassical, true, 0x17, T12))
	{
		a := &probe.Result{Kind: probe.KindBrowser, ErrorKind: "reset", Error: "connection closed during handshake", DurationMs: 120}
		add("payments.oldbank-gateway.com", 12, 2, false, trust.Public, "Entrust Certification Authority - L1K", a, pr(probe.KindPQOnly, false, 0, 0), pr(probe.KindCNSA, false, 0, 0), pr(probe.KindClassical, true, 0x17, T13))
	}
	for i, h := range []string{"www.reddit.com", "www.espn.com"} {
		a, b, c, d := pq()
		specs = append(specs, spec{host: h, visits: 30 - i*10, ago: i, a: a, b: b, c: c, d: d, trust: trust.Intercepted, vendor: "Zscaler", issuer: "Zscaler Intermediate Root CA (zscaler.net)"})
	}
	{
		a := &probe.Result{Kind: probe.KindBrowser, ErrorKind: "dns", Error: "DNS lookup failed: no such host", DurationMs: 15}
		add("old-intranet.acme.local", 3, 20, true, trust.Unknown, "", a, nil, nil, nil)
	}

	var out []scan.Result
	for _, s := range specs {
		r := scan.Result{Host: s.host, Port: 443, Visits: s.visits, LastVisit: now.AddDate(0, 0, -s.ago).Add(-3 * time.Hour),
			Sources: []string{"Google Chrome · Default"}, Internal: s.internal, Probes: map[probe.Kind]*probe.Result{}}
		if s.visits%3 == 0 {
			r.Sources = append(r.Sources, "Microsoft Edge · Default")
		}
		if s.internal {
			r.InternalReason = "internal domain suffix .corp.acme.com"
		}
		flat := map[probe.Kind]probe.Result{}
		for k, p := range map[probe.Kind]*probe.Result{probe.KindBrowser: s.a, probe.KindPQOnly: s.b, probe.KindCNSA: s.c, probe.KindClassical: s.d} {
			if p != nil {
				r.Probes[k] = p
				flat[k] = *p
			}
		}
		r.Trust = trust.Verdict{Status: s.trust, Vendor: s.vendor}
		if s.trust == trust.Intercepted {
			r.Trust.Detail = "public site presented a certificate from a private CA installed on this Mac"
		}
		if s.issuer != "" {
			r.Trust.Cert = &trust.CertInfo{Subject: s.host, Issuer: s.issuer, SigAlg: "ECDSA-SHA256", KeyType: "ECDSA P-256",
				NotAfter: now.AddDate(0, 2, 0), DaysLeft: 61, ChainLen: 2, RootIssuer: "ISRG Root X1"}
		}
		r.Assessment = classify.Assess(flat, r.Trust.Status, classify.PolicyHybrid)
		r.Priority = classify.Priority(r.Assessment.Severity, r.Visits, r.LastVisit, now)
		out = append(out, r)
	}
	scan.SortForReport(out)
	return out
}

func sampleData() Data {
	now := time.Date(2026, 12, 3, 14, 30, 0, 0, time.Local)
	res := sampleResults(now)
	return New(Meta{
		Tool: "PQC Checker", Version: "0.1.0", GeneratedAt: now, LookbackDays: 30, TopN: 300,
		Policy: classify.PolicyHybrid, Proxy: "direct", Platform: "darwin/arm64",
		Sources:     []SourceSummary{{Label: "Google Chrome · Default", Hosts: 212}, {Label: "Microsoft Edge · Default", Hosts: 64}},
		TotalUnique: 241, SkippedLocal: 4, DurationSec: 38, ProbesEnabled: true,
	}, res)
}

func TestHTMLRendersAndIsSelfContained(t *testing.T) {
	var buf bytes.Buffer
	d := sampleData()
	d.Results[0].Host = `evil</script><script>alert(1)</script>.example`
	if err := WriteHTML(&buf, d); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	if strings.Contains(s, "<script>alert(1)") {
		t.Fatal("hostname not escaped inside the data block")
	}
	for _, bad := range []string{"http://cdn", "https://cdn", "<link rel=\"stylesheet\"", "src=\"http"} {
		if strings.Contains(s, bad) {
			t.Errorf("report references external resource: %q", bad)
		}
	}
	if path := os.Getenv("PQC_SAMPLE_OUT"); path != "" {
		var clean bytes.Buffer
		_ = WriteHTML(&clean, sampleData())
		if err := os.WriteFile(path, clean.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		fmt.Println("sample written to", path)
	}
}

func TestCSVFormulaInjectionNeutralised(t *testing.T) {
	d := sampleData()
	d.Results[0].Sources = []string{"=HYPERLINK(\"x\")"}
	var buf bytes.Buffer
	if err := WriteCSV(&buf, d); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != len(d.Results)+1 || len(rows[0]) != len(CSVHeader) {
		t.Fatalf("csv shape %dx%d", len(rows), len(rows[0]))
	}
	if !strings.HasPrefix(rows[1][19], "'=") {
		t.Errorf("formula not neutralised: %q", rows[1][19])
	}
}

// gentleSplitData is the sample as a two-step run at the gentle pace: only
// the probes the verdict needs are present.
func gentleSplitData() Data {
	d := sampleData()
	for i := range d.Results {
		r := &d.Results[i]
		a := r.Probes[probe.KindBrowser]
		delete(r.Probes, probe.KindCNSA)
		if a != nil && a.OK {
			delete(r.Probes, probe.KindClassical)
			if a.PQ || a.VersionNum < tls.VersionTLS13 {
				delete(r.Probes, probe.KindPQOnly)
			}
		}
		flat := map[probe.Kind]probe.Result{}
		for k, p := range r.Probes {
			flat[k] = *p
		}
		r.Assessment = classify.Assess(flat, r.Trust.Status, classify.PolicyHybrid)
	}
	m := d.Meta
	m.Mode, m.CollectedAt, m.CollectedOn = "split", m.GeneratedAt.Add(-20*time.Minute), "darwin/arm64"
	m.Platform = "linux/amd64"
	m.PaceName = "gentle"
	m.Pace = "gentle: 4 sites at a time, up to 3 new connections/s, one site per domain at a time (1s apart), only the probes each verdict needs"
	m.SkippedInternal = 3
	return New(m, d.Results)
}

func TestGentleSplitReport(t *testing.T) {
	full, gentle := sampleData(), gentleSplitData()
	untested := 0
	for i, r := range gentle.Results {
		if r.Assessment.Verdict != full.Results[i].Assessment.Verdict {
			t.Errorf("%s: verdict %s at gentle pace, %s with all probes", r.Host, r.Assessment.Verdict, full.Results[i].Assessment.Verdict)
		}
		if r.Assessment.CNSAUntested {
			untested++
		}
	}
	if untested == 0 {
		t.Error("no CNSA 'not tested' results in the gentle sample")
	}
	var buf bytes.Buffer
	if err := WriteHTML(&buf, gentle); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"mode":"split"`, `"cnsaUntested":true`, `"paceName":"gentle"`, `"collectedOn":"darwin/arm64"`, `cnsaCell`} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("report lacks %s", want)
		}
	}
	if path := os.Getenv("PQC_SAMPLE_OUT_SPLIT"); path != "" {
		_ = os.WriteFile(path, buf.Bytes(), 0o644)
	}
}
