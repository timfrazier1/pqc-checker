package probe

import "testing"

// buildServerHello builds a TLS record containing a ServerHello (or HRR).
func buildServerHello(hrr bool, group uint16) []byte {
	random := make([]byte, 32)
	if hrr {
		copy(random, hrrRandom)
	}
	var ext []byte
	ext = append(ext, 0x00, 43, 0x00, 0x02, 0x03, 0x04) // supported_versions: TLS 1.3
	if hrr {
		ext = append(ext, 0x00, 51, 0x00, 0x02, byte(group>>8), byte(group))
	} else {
		ext = append(ext, 0x00, 51, 0x00, 0x06, byte(group>>8), byte(group), 0x00, 0x02, 0xAA, 0xBB)
	}
	body := []byte{0x03, 0x03}
	body = append(body, random...)
	body = append(body, 0x00)       // session id len
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x00)       // compression
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{0x02, 0x00, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{22, 0x03, 0x03, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

func TestParseServerHelloAndHRR(t *testing.T) {
	var flight []byte
	flight = append(flight, buildServerHello(true, 0x0017)...) // HRR -> P-256
	flight = append(flight, 20, 0x03, 0x03, 0x00, 0x01, 0x01)  // CCS
	flight = append(flight, buildServerHello(false, 0x0017)...)
	flight = append(flight, 23, 0x03, 0x03, 0x00, 0x02, 0xDE, 0xAD) // encrypted
	wi := ParseServerFlight(flight)
	if !wi.HRR || wi.HRRGroup != 0x0017 || wi.ServerGroup != 0x0017 || wi.Version != 0x0304 || wi.CipherSuite != 0x1301 || !wi.SawEncrypted {
		t.Fatalf("parse wrong: %+v", wi)
	}
}

func TestParseAlert(t *testing.T) {
	wi := ParseServerFlight([]byte{21, 0x03, 0x03, 0x00, 0x02, 0x02, 40})
	if !wi.AlertSeen || AlertName(wi.Alert) != "handshake_failure" {
		t.Fatalf("alert parse wrong: %+v", wi)
	}
}

func TestParseTruncatedIsSafe(t *testing.T) {
	full := buildServerHello(false, 0x11EC)
	for i := 0; i < len(full); i++ {
		_ = ParseServerFlight(full[:i]) // must not panic
	}
}

func TestGroupTable(t *testing.T) {
	if g := LookupGroup(0x11EC); !g.PQ || g.CNSA2 || g.Name != "X25519MLKEM768" {
		t.Errorf("X25519MLKEM768: %+v", g)
	}
	if g := LookupGroup(0x11ED); !g.PQ || !g.CNSA2 {
		t.Errorf("SecP384r1MLKEM1024: %+v", g)
	}
	if g := LookupGroup(0x001D); g.PQ {
		t.Errorf("X25519 marked PQ")
	}
}
