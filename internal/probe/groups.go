package probe

import (
	"crypto/tls"
	"fmt"
)

// Group describes a TLS named group (key exchange).
type Group struct {
	ID    uint16
	Name  string
	PQ    bool // includes a post-quantum KEM (ML-KEM / Kyber)
	CNSA2 bool // meets CNSA 2.0 (ML-KEM-1024)
	Draft bool // pre-standard (Kyber draft)
}

var groups = map[uint16]Group{
	0x11EC: {0x11EC, "X25519MLKEM768", true, false, false},
	0x11EB: {0x11EB, "SecP256r1MLKEM768", true, false, false},
	0x11ED: {0x11ED, "SecP384r1MLKEM1024", true, true, false},
	0x0202: {0x0202, "MLKEM1024", true, true, false},
	0x0201: {0x0201, "MLKEM768", true, false, false},
	0x0200: {0x0200, "MLKEM512", true, false, false},
	0x6399: {0x6399, "X25519Kyber768Draft00", true, false, true},
	0x001D: {0x001D, "X25519", false, false, false},
	0x001E: {0x001E, "X448", false, false, false},
	0x0017: {0x0017, "P-256", false, false, false},
	0x0018: {0x0018, "P-384", false, false, false},
	0x0019: {0x0019, "P-521", false, false, false},
	0x0100: {0x0100, "ffdhe2048", false, false, false},
	0x0101: {0x0101, "ffdhe3072", false, false, false},
	0x0102: {0x0102, "ffdhe4096", false, false, false},
}

// LookupGroup returns metadata for a group ID (unknown IDs get a hex name).
func LookupGroup(id uint16) Group {
	if g, ok := groups[id]; ok {
		return g
	}
	return Group{ID: id, Name: fmt.Sprintf("0x%04X", id)}
}

// Client offers for each probe.
var (
	// BrowserLike matches Chrome/Edge defaults: X25519MLKEM768, X25519,
	// P-256, P-384, with key shares for X25519MLKEM768 + X25519.
	BrowserLike = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	// PQOnly offers only standardized hybrid PQ groups.
	PQOnly = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	// CNSAOnly offers only CNSA 2.0-grade (ML-KEM-1024) groups.
	CNSAOnly = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}
	// Classical offers only classical ECDHE groups.
	Classical = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
)

// VersionName returns "TLS 1.3" etc.
func VersionName(v uint16) string {
	switch v {
	case 0:
		return ""
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04X", v)
	}
}
