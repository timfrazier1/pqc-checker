// Package classify turns probe results into a verdict, a compliance flag,
// a severity, and a remediation hint.
package classify

import (
	"crypto/tls"
	"math"
	"net"
	"strings"
	"time"

	"pqc-checker/internal/probe"
	"pqc-checker/internal/trust"
)

// Verdict codes.
const (
	PQC             = "pqc"               // browser-like handshake negotiated a PQ hybrid
	PQCNotPreferred = "pqc-not-preferred" // PQ supported, but classical chosen by default
	Classical       = "classical"         // TLS 1.3, classical key exchange only
	LegacyTLS       = "legacy-tls"        // TLS 1.2 or lower: PQ impossible
	PQBreaks        = "pq-breaks"         // fails when PQ is offered, works without it
	Inspected       = "inspected"         // TLS inspection proxy answered; site not measured
	Unreachable     = "unreachable"       // no TLS connection possible
	NotTested       = "not-tested"        // not probed (-no-probe, -skip-internal, interrupted run)
)

// Labels for display.
var Labels = map[string]string{
	PQC:             "PQC used",
	PQCNotPreferred: "PQC supported, not preferred",
	Classical:       "Classical only",
	LegacyTLS:       "Legacy TLS (≤ 1.2)",
	PQBreaks:        "Breaks with PQC offer",
	Inspected:       "Inspected by proxy",
	Unreachable:     "Unreachable",
	NotTested:       "Not tested",
}

// Policy values.
const (
	PolicyHybrid = "hybrid" // any standardized hybrid ML-KEM group is compliant
	PolicyCNSA2  = "cnsa2"  // only ML-KEM-1024-based groups are compliant
)

// Assessment is the classification of one host.
type Assessment struct {
	Verdict     string `json:"verdict"`
	Label       string `json:"label"`
	UsedPQC     bool   `json:"usedPqc"`     // negotiated PQ with a browser-like offer
	SupportsPQC bool   `json:"supportsPqc"` // completes a PQ-only handshake
	CNSA2       bool   `json:"cnsa2"`       // completes an ML-KEM-1024-only handshake
	// CNSAUntested: the ML-KEM-1024 probe didn't run (only the needed probes
	// run at the low and gentle paces with the hybrid policy), so CNSA2=false
	// means "unknown", not "no".
	CNSAUntested bool     `json:"cnsaUntested,omitempty"`
	Compliant    bool     `json:"compliant"` // per selected policy
	Measured     string   `json:"measured"`  // "site" | "proxy" | "none"
	Severity     int      `json:"severity"`  // 0 (fine) .. 4 (worst)
	Hint         string   `json:"hint"`
	Notes        []string `json:"notes,omitempty"`
}

// Assess classifies a host from its probe results and trust status.
func Assess(r map[probe.Kind]probe.Result, trustStatus, policy string) Assessment {
	a, b, c, d := r[probe.KindBrowser], r[probe.KindPQOnly], r[probe.KindCNSA], r[probe.KindClassical]
	var as Assessment
	as.UsedPQC = a.OK && a.PQ
	as.SupportsPQC = b.OK || as.UsedPQC
	as.CNSA2 = c.OK || (a.OK && a.CNSA2)
	_, cRan := r[probe.KindCNSA]
	as.Measured = "site"

	switch {
	case !a.OK && !d.OK && !b.OK:
		as.Verdict = Unreachable
		as.Measured = "none"
	case trustStatus == trust.Intercepted:
		as.Verdict = Inspected
		as.Measured = "proxy"
	case a.OK && a.PQ:
		as.Verdict = PQC
	case a.OK && a.VersionNum != 0 && a.VersionNum < tls.VersionTLS13:
		as.Verdict = LegacyTLS
	case a.OK && b.OK:
		as.Verdict = PQCNotPreferred
	case a.OK:
		as.Verdict = Classical
	case d.OK: // A failed but a classical-only hello works
		as.Verdict = PQBreaks
	case b.OK: // only PQ-only succeeded (unusual)
		as.Verdict = PQC
		as.UsedPQC = false
	default:
		as.Verdict = Unreachable
		as.Measured = "none"
	}

	if policy == PolicyCNSA2 {
		as.Compliant = as.CNSA2 && as.Measured == "site"
	} else {
		as.Compliant = as.SupportsPQC && as.Measured == "site"
	}
	as.CNSAUntested = !cRan && !as.CNSA2 && as.Measured == "site" && as.Verdict != LegacyTLS // TLS ≤ 1.2 rules PQ out
	as.Label = Labels[as.Verdict]
	as.Severity = severity(as, policy)
	as.Hint = hint(as.Verdict, a, d)
	as.Notes = notes(a, b, c, d, as)
	return as
}

func severity(as Assessment, policy string) int {
	switch as.Verdict {
	case PQC:
		if policy == PolicyCNSA2 && !as.CNSA2 {
			return 1
		}
		return 0
	case PQCNotPreferred:
		return 2
	case Classical:
		return 3
	case LegacyTLS, PQBreaks:
		return 4
	case Inspected:
		return 1
	}
	return 0
}

func hint(verdict string, a, d probe.Result) string {
	switch verdict {
	case PQC:
		return "No action needed for key exchange. Certificates are still classical everywhere in the public WebPKI; track PQ signatures separately."
	case PQCNotPreferred:
		return "The server supports hybrid ML-KEM but picked a classical group. Put X25519MLKEM768 first in the server's group preference list and make sure it honours the client's key share."
	case Classical:
		return "Enable the hybrid group X25519MLKEM768 on the server, CDN, or load balancer that terminates TLS. Examples: OpenSSL 3.5+ (nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;), BoringSSL/AWS-LC-based stacks, Go 1.24+. If a CDN or WAF fronts the site, enable PQ there."
	case LegacyTLS:
		return "The server does not offer TLS 1.3. Post-quantum key exchange requires TLS 1.3. Enable TLS 1.3 first, then X25519MLKEM768."
	case PQBreaks:
		return "The handshake fails when a post-quantum key share is offered (the ClientHello is ~1.2 KB larger) but works without it. This usually means a buggy load balancer, firewall or IDS in front of the server. Current Chrome/Edge users may see connection errors."
	case Inspected:
		return "Your organization's TLS inspection proxy answered instead of the site, so this result reflects the proxy. Re-run on a network without inspection (--proxy none from a home or hotspot network) or check the proxy's server-side logs."
	case Unreachable:
		if a.ErrorKind == "dns" || d.ErrorKind == "dns" {
			return "The host no longer resolves in DNS (it may be retired, VPN-only, or a typo in history)."
		}
		return "No TLS connection could be made from this network (it may require VPN, be retired, or block this network)."
	}
	return ""
}

func notes(a, b, c, d probe.Result, as Assessment) []string {
	var n []string
	if a.HRR {
		g := a.HRRGroup
		if g == "" {
			g = "a different group"
		}
		n = append(n, "Server sent a HelloRetryRequest for "+g+" (costs an extra round trip).")
	}
	if as.SupportsPQC && !as.CNSA2 && !as.CNSAUntested {
		n = append(n, "Supports ML-KEM-768 hybrids but not ML-KEM-1024 (CNSA 2.0).")
	}
	if as.CNSAUntested {
		n = append(n, "ML-KEM-1024 (CNSA 2.0) support wasn't tested at this pace; use -policy cnsa2 or -pace fast to check it.")
	}
	if as.CNSA2 {
		n = append(n, "Supports ML-KEM-1024 (CNSA 2.0 grade).")
	}
	if !b.OK && b.Alert != "" && as.Verdict != Unreachable {
		n = append(n, "PQ-only handshake rejected with alert "+b.Alert+".")
	}
	return n
}

// NotTestedAssessment returns the assessment for a host that wasn't probed.
func NotTestedAssessment(hint string) Assessment {
	return Assessment{Verdict: NotTested, Label: Labels[NotTested], Measured: "none", Hint: hint}
}

// Priority ranks what to fix first: severity × visit weight × recency.
func Priority(severity, visits int, last, now time.Time) float64 {
	if severity <= 0 {
		return 0
	}
	days := now.Sub(last).Hours() / 24
	rec := 0.5
	switch {
	case days <= 7:
		rec = 1
	case days <= 14:
		rec = 0.75
	}
	p := float64(severity) * (1 + math.Log1p(float64(visits))) * rec
	return math.Round(p*10) / 10
}

// DefaultInternalSuffixes are DNS suffixes treated as internal.
var DefaultInternalSuffixes = []string{
	".local", ".internal", ".intranet", ".corp", ".lan", ".home.arpa", ".localdomain", ".private",
}

// cgnat is 100.64.0.0/10 (used by Zscaler ZPA, Tailscale, carrier NAT).
var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// IsInternalIP reports private, CGNAT and unique-local addresses.
func IsInternalIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip)
}

// InternalByName decides internal status from the hostname alone.
func InternalByName(host string, extraSuffixes []string) (bool, string) {
	if ip := net.ParseIP(host); ip != nil {
		if IsInternalIP(ip) {
			return true, "private IP address"
		}
		return false, ""
	}
	if !strings.Contains(host, ".") {
		return true, "single-label hostname"
	}
	for _, s := range append(append([]string{}, DefaultInternalSuffixes...), extraSuffixes...) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		if !strings.HasPrefix(s, ".") {
			s = "." + s
		}
		if strings.HasSuffix(host, s) || host == s[1:] {
			return true, "internal domain suffix " + s
		}
	}
	return false, ""
}

// InternalByAddrs decides internal status from resolved addresses: internal
// only if every address is private/CGNAT/ULA.
func InternalByAddrs(ips []net.IP) (bool, string) {
	if len(ips) == 0 {
		return false, ""
	}
	for _, ip := range ips {
		if !IsInternalIP(ip) {
			return false, ""
		}
	}
	return true, "resolves to a private address"
}
