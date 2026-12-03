// Package trust evaluates a server certificate chain against two trust
// stores - a bundled public WebPKI root set (Mozilla NSS via
// golang.org/x/crypto) and the operating system store - to tell apart:
//
//	public       - chains to a public root: we measured the real site
//	internal-pki - chains only to an OS-installed private CA, internal host
//	intercepted  - external host whose cert chains only to an OS-installed
//	               CA: a TLS-inspection proxy answered, not the site
//	untrusted    - fails both (expired, wrong name, self-signed, ...)
package trust

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"strings"
	"time"

	"golang.org/x/crypto/x509roots/fallback/bundle"
)

// Status values.
const (
	Public      = "public"
	InternalPKI = "internal-pki"
	Intercepted = "intercepted"
	Untrusted   = "untrusted"
	Unknown     = "unknown"
)

// Evaluator holds the two trust stores.
type Evaluator struct {
	Public *x509.CertPool
	// System is the OS pool. nil means "use the platform verifier"
	// (macOS Security framework / Windows CryptoAPI), which includes user-,
	// MDM- and Group Policy-installed CAs.
	System *x509.CertPool
	Now    func() time.Time
}

// New builds an Evaluator with the bundled public roots and the OS store.
func New() *Evaluator {
	p := x509.NewCertPool()
	for r := range bundle.Roots() {
		c, err := x509.ParseCertificate(r.Certificate)
		if err != nil {
			continue
		}
		if r.Constraint == nil {
			p.AddCert(c)
		} else {
			p.AddCertWithConstraint(c, r.Constraint)
		}
	}
	return &Evaluator{Public: p, Now: time.Now}
}

// CertInfo summarises the leaf certificate (no private data).
type CertInfo struct {
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	IssuerOrg  string    `json:"issuerOrg,omitempty"`
	RootIssuer string    `json:"rootIssuer,omitempty"`
	SigAlg     string    `json:"sigAlg"`
	KeyType    string    `json:"keyType"`
	NotAfter   time.Time `json:"notAfter"`
	DaysLeft   int       `json:"daysLeft"`
	ChainLen   int       `json:"chainLen"`
	PQSig      bool      `json:"pqSig"` // ML-DSA / SLH-DSA signature (none in WebPKI yet)
}

// Verdict is the trust evaluation outcome.
type Verdict struct {
	Status string    `json:"status"`
	Detail string    `json:"detail,omitempty"`
	Vendor string    `json:"vendor,omitempty"` // likely inspection product
	Cert   *CertInfo `json:"cert,omitempty"`
}

// Evaluate classifies chain for host. internal says whether the host was
// tagged internal (private address / internal suffix).
func (e *Evaluator) Evaluate(host string, chain []*x509.Certificate, internal bool) Verdict {
	if len(chain) == 0 {
		return Verdict{Status: Unknown, Detail: "no certificate received"}
	}
	v := Verdict{Cert: Describe(chain, e.Now())}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{DNSName: host, Intermediates: inter, CurrentTime: e.Now()}

	pubOpts := opts
	pubOpts.Roots = e.Public
	pubChains, pubErr := chain[0].Verify(pubOpts)
	if pubErr == nil {
		v.Status = Public
		if len(pubChains) > 0 {
			root := pubChains[0][len(pubChains[0])-1]
			v.Cert.RootIssuer = name(root.Subject.CommonName, root.Subject.Organization)
		}
		return v
	}

	sysOpts := opts
	sysOpts.Roots = e.System // nil => platform verifier
	_, sysErr := chain[0].Verify(sysOpts)
	vendor := InspectionVendor(chain)

	switch {
	case sysErr == nil && internal:
		v.Status = InternalPKI
		v.Detail = "trusted via a private CA installed on this computer"
	case sysErr == nil:
		v.Status = Intercepted
		v.Detail = "public site presented a certificate from a private CA installed on this computer - a TLS inspection proxy is likely answering for the site"
		v.Vendor = vendor
	case vendor != "" && !internal:
		v.Status = Intercepted
		v.Vendor = vendor
		v.Detail = "certificate issued by a TLS inspection product (" + vendor + ")"
	default:
		v.Status = Untrusted
		v.Detail = describeVerifyErr(pubErr)
	}
	return v
}

// inspectionVendors maps issuer substrings to TLS-inspection products.
var inspectionVendors = []struct{ match, vendor string }{
	{"zscaler", "Zscaler"},
	{"palo alto", "Palo Alto Networks"},
	{"paloalto", "Palo Alto Networks"},
	{"netskope", "Netskope"},
	{"fortinet", "Fortinet"},
	{"fortigate", "Fortinet"},
	{"forcepoint", "Forcepoint"},
	{"websense", "Forcepoint"},
	{"cisco umbrella", "Cisco Umbrella"},
	{"opendns", "Cisco Umbrella"},
	{"blue coat", "Symantec/Broadcom ProxySG"},
	{"bluecoat", "Symantec/Broadcom ProxySG"},
	{"proxysg", "Symantec/Broadcom ProxySG"},
	{"cloudflare for teams", "Cloudflare Zero Trust"},
	{"cloudflare gateway", "Cloudflare Zero Trust"},
	{"menlo security", "Menlo Security"},
	{"iboss", "iboss"},
	{"check point", "Check Point"},
	{"checkpoint", "Check Point"},
	{"sophos", "Sophos"},
	{"barracuda", "Barracuda"},
	{"mcafee web gateway", "Skyhigh/McAfee Web Gateway"},
	{"skyhigh", "Skyhigh Security"},
	{"contentkeeper", "ContentKeeper"},
	{"lightspeed", "Lightspeed Systems"},
	{"securly", "Securly"},
	{"untangle", "Untangle"},
	{"watchguard", "WatchGuard"},
	{"sonicwall", "SonicWall"},
}

// InspectionVendor guesses the TLS inspection product from the chain issuers.
func InspectionVendor(chain []*x509.Certificate) string {
	for _, c := range chain {
		s := strings.ToLower(c.Issuer.String() + " " + c.Subject.String())
		for _, iv := range inspectionVendors {
			if strings.Contains(s, iv.match) {
				return iv.vendor
			}
		}
	}
	return ""
}

// Describe summarises the leaf certificate.
func Describe(chain []*x509.Certificate, now time.Time) *CertInfo {
	leaf := chain[0]
	ci := &CertInfo{
		Subject:  leaf.Subject.CommonName,
		Issuer:   name(leaf.Issuer.CommonName, leaf.Issuer.Organization),
		SigAlg:   leaf.SignatureAlgorithm.String(),
		KeyType:  keyType(leaf),
		NotAfter: leaf.NotAfter.UTC(),
		DaysLeft: int(leaf.NotAfter.Sub(now).Hours() / 24),
		ChainLen: len(chain),
	}
	if len(leaf.Issuer.Organization) > 0 {
		ci.IssuerOrg = leaf.Issuer.Organization[0]
	}
	if ci.Subject == "" && len(leaf.DNSNames) > 0 {
		ci.Subject = leaf.DNSNames[0]
	}
	sig := strings.ToUpper(ci.SigAlg)
	ci.PQSig = strings.Contains(sig, "ML-DSA") || strings.Contains(sig, "MLDSA") || strings.Contains(sig, "SLH-DSA")
	return ci
}

func keyType(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA " + itoa(k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	s := c.PublicKeyAlgorithm.String()
	if s == "" || s == "0" {
		return "unknown"
	}
	return s
}

func name(cn string, org []string) string {
	if cn != "" {
		return cn
	}
	if len(org) > 0 {
		return org[0]
	}
	return "(unnamed)"
}

func describeVerifyErr(err error) string {
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	var ua x509.UnknownAuthorityError
	switch {
	case errors.As(err, &hn):
		return "certificate does not match the hostname"
	case errors.As(err, &ci):
		if ci.Reason == x509.Expired {
			return "certificate expired or not yet valid"
		}
		return "certificate invalid: " + ci.Error()
	case errors.As(err, &ua):
		return "certificate not issued by a trusted CA (self-signed or private CA not installed)"
	case err != nil:
		return err.Error()
	}
	return ""
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
