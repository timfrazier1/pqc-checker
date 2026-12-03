package probe

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
)

// recordingConn tees the first bytes received from the server so the
// plaintext part of the handshake (ServerHello, HelloRetryRequest, alerts)
// can be parsed directly off the wire. This gives a library-independent
// record of what the server chose, even when the handshake fails.
type recordingConn struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

const recordLimit = 64 << 10

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.mu.Lock()
		if c.buf.Len() < recordLimit {
			c.buf.Write(p[:min(n, recordLimit-c.buf.Len())])
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *recordingConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.buf.Bytes()...)
}

// hrrRandom is the special ServerHello.random marking a HelloRetryRequest.
var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// WireInfo is what could be read from the server's plaintext handshake.
type WireInfo struct {
	HRR          bool   // server sent a HelloRetryRequest
	HRRGroup     uint16 // group the server asked for in the HRR
	ServerGroup  uint16 // key_share group in the (final) ServerHello, or TLS1.2 ServerKeyExchange curve
	Version      uint16 // negotiated version from ServerHello (supported_versions aware)
	CipherSuite  uint16
	Alert        uint8 // first plaintext alert description, if any
	AlertSeen    bool
	SawEncrypted bool
}

// ParseServerFlight parses TLS records sent by the server up to the first
// encrypted record.
func ParseServerFlight(b []byte) WireInfo {
	var wi WireInfo
	var hs []byte // concatenated handshake-record payloads
	for len(b) >= 5 {
		typ := b[0]
		l := int(binary.BigEndian.Uint16(b[3:5]))
		if len(b) < 5+l {
			break
		}
		payload := b[5 : 5+l]
		b = b[5+l:]
		switch typ {
		case 22: // handshake
			hs = append(hs, payload...)
		case 21: // alert (plaintext only before encryption starts)
			if len(payload) >= 2 && !wi.AlertSeen {
				wi.Alert, wi.AlertSeen = payload[1], true
			}
		case 20: // change_cipher_spec (TLS 1.3 middlebox compat) - continue
		case 23: // application_data: encrypted from here on
			wi.SawEncrypted = true
			parseHandshakes(hs, &wi)
			return wi
		}
	}
	parseHandshakes(hs, &wi)
	return wi
}

func parseHandshakes(hs []byte, wi *WireInfo) {
	for len(hs) >= 4 {
		mt := hs[0]
		l := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if len(hs) < 4+l {
			return
		}
		body := hs[4 : 4+l]
		hs = hs[4+l:]
		switch mt {
		case 2: // ServerHello / HelloRetryRequest
			parseServerHello(body, wi)
		case 12: // ServerKeyExchange (TLS 1.2 ECDHE): curve_type(1)=3, named_curve(2)
			if len(body) >= 3 && body[0] == 3 {
				wi.ServerGroup = binary.BigEndian.Uint16(body[1:3])
			}
		}
	}
}

func parseServerHello(b []byte, wi *WireInfo) {
	// legacy_version(2) random(32) session_id(1+n) cipher(2) compression(1) [extensions(2+n)]
	if len(b) < 2+32+1 {
		return
	}
	version := binary.BigEndian.Uint16(b[0:2])
	isHRR := bytes.Equal(b[2:34], hrrRandom)
	p := 34
	sidLen := int(b[p])
	p += 1 + sidLen
	if len(b) < p+3 {
		return
	}
	cipher := binary.BigEndian.Uint16(b[p : p+2])
	p += 3
	var group uint16
	if len(b) >= p+2 {
		extLen := int(binary.BigEndian.Uint16(b[p : p+2]))
		p += 2
		ext := b[p:min(len(b), p+extLen)]
		for len(ext) >= 4 {
			et := binary.BigEndian.Uint16(ext[0:2])
			el := int(binary.BigEndian.Uint16(ext[2:4]))
			if len(ext) < 4+el {
				break
			}
			ed := ext[4 : 4+el]
			ext = ext[4+el:]
			switch et {
			case 43: // supported_versions (selected_version)
				if len(ed) == 2 {
					version = binary.BigEndian.Uint16(ed)
				}
			case 51: // key_share: ServerHello = group(2)+key; HRR = selected_group(2)
				if len(ed) >= 2 {
					group = binary.BigEndian.Uint16(ed[0:2])
				}
			}
		}
	}
	if isHRR {
		wi.HRR = true
		wi.HRRGroup = group
		return
	}
	wi.Version = version
	wi.CipherSuite = cipher
	if group != 0 {
		wi.ServerGroup = group
	}
}

// alertNames maps TLS alert descriptions to names.
var alertNames = map[uint8]string{
	0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
	40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate",
	44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
	47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied", 50: "decode_error",
	51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security",
	80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
	109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name",
	116: "certificate_required", 120: "no_application_protocol",
}

// AlertName returns the RFC name of an alert description.
func AlertName(d uint8) string {
	if s, ok := alertNames[d]; ok {
		return s
	}
	return "alert_" + itoa(int(d))
}

func itoa(n int) string {
	var buf [8]byte
	i := len(buf)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
