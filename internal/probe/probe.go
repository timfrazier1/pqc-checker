// Package probe performs TLS handshakes against a host with different
// ClientHello offers and records what the server negotiated.
//
// Only the TLS handshake is performed: no HTTP request is sent, no cookies
// or credentials exist in the client, and the connection is closed as soon
// as the handshake completes or fails.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Dialer opens the TCP connection (direct or through a proxy tunnel).
type Dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Kind identifies which ClientHello a probe sends.
type Kind string

const (
	KindBrowser   Kind = "browser"   // Probe A: what a current Chrome/Edge gets
	KindPQOnly    Kind = "pq-only"   // Probe B: does the server support PQ at all
	KindCNSA      Kind = "cnsa"      // Probe C: ML-KEM-1024 (CNSA 2.0)
	KindClassical Kind = "classical" // Probe D: classical baseline / reachability
)

// AllKinds in execution order.
var AllKinds = []Kind{KindBrowser, KindPQOnly, KindCNSA, KindClassical}

// Result of one handshake.
type Result struct {
	Kind       Kind   `json:"kind"`
	OK         bool   `json:"ok"`
	Version    string `json:"version,omitempty"`
	Cipher     string `json:"cipher,omitempty"`
	Group      string `json:"group,omitempty"`
	GroupID    uint16 `json:"groupId,omitempty"`
	PQ         bool   `json:"pq"`
	CNSA2      bool   `json:"cnsa2"`
	HRR        bool   `json:"hrr"`
	HRRGroup   string `json:"hrrGroup,omitempty"`
	ALPN       string `json:"alpn,omitempty"`
	DurationMs int64  `json:"durationMs"`
	ErrorKind  string `json:"errorKind,omitempty"` // dns|timeout|refused|reset|alert|not-tls|proxy|blocked|version|error
	Error      string `json:"error,omitempty"`
	Alert      string `json:"alert,omitempty"`
	VersionNum uint16 `json:"versionNum,omitempty"`

	certs []*x509.Certificate
}

// Certificates returns the server's certificate chain (if received).
func (r *Result) Certificates() []*x509.Certificate { return r.certs }

func configFor(kind Kind, host string) *tls.Config {
	cfg := &tls.Config{
		ServerName: host,
		// Certificate trust is evaluated separately (package trust) so that
		// sites behind an inspection proxy or a private CA are still measured.
		InsecureSkipVerify: true, //nolint:gosec // verification done in trust package
		NextProtos:         []string{"h2", "http/1.1"},
		MaxVersion:         tls.VersionTLS13,
	}
	switch kind {
	case KindBrowser:
		cfg.CurvePreferences = BrowserLike
		cfg.MinVersion = tls.VersionTLS10
	case KindPQOnly:
		cfg.CurvePreferences = PQOnly
		cfg.MinVersion = tls.VersionTLS13
	case KindCNSA:
		cfg.CurvePreferences = CNSAOnly
		cfg.MinVersion = tls.VersionTLS13
	case KindClassical:
		cfg.CurvePreferences = Classical
		cfg.MinVersion = tls.VersionTLS10
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		// Legacy versions need the legacy cipher suites to be offered so a
		// TLS 1.0/1.1-only server can be identified rather than just failing.
		for _, cs := range tls.InsecureCipherSuites() {
			cfg.CipherSuites = append(cfg.CipherSuites, cs.ID)
		}
		for _, cs := range tls.CipherSuites() {
			cfg.CipherSuites = append(cfg.CipherSuites, cs.ID)
		}
	}
	return cfg
}

// Run performs one handshake of the given kind against host:port.
func Run(ctx context.Context, d Dialer, host string, port int, kind Kind, timeout time.Duration) Result {
	res := Result{Kind: kind}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.DurationMs = time.Since(start).Milliseconds()
		res.ErrorKind, res.Error = classifyErr(err, nil)
		return res
	}
	rc := &recordingConn{Conn: raw}
	conn := tls.Client(rc, configFor(kind, host))
	defer conn.Close()

	herr := conn.HandshakeContext(ctx)
	res.DurationMs = time.Since(start).Milliseconds()
	wi := ParseServerFlight(rc.bytes())
	if wi.HRR {
		res.HRR = true
		if wi.HRRGroup != 0 {
			res.HRRGroup = LookupGroup(wi.HRRGroup).Name
		}
	}
	if herr != nil {
		res.ErrorKind, res.Error = classifyErr(herr, &wi)
		if wi.AlertSeen {
			res.Alert = AlertName(wi.Alert)
		}
		// Even on failure, record what the server said it chose.
		if wi.Version != 0 {
			res.VersionNum = wi.Version
			res.Version = VersionName(wi.Version)
		}
		if wi.ServerGroup != 0 {
			g := LookupGroup(wi.ServerGroup)
			res.Group, res.GroupID = g.Name, g.ID
		}
		return res
	}

	st := conn.ConnectionState()
	res.OK = true
	res.VersionNum = st.Version
	res.Version = VersionName(st.Version)
	res.Cipher = tls.CipherSuiteName(st.CipherSuite)
	res.ALPN = st.NegotiatedProtocol
	gid := uint16(st.CurveID)
	if gid == 0 {
		gid = wi.ServerGroup // fall back to wire value
	}
	if gid != 0 {
		g := LookupGroup(gid)
		res.Group, res.GroupID, res.PQ, res.CNSA2 = g.Name, g.ID, g.PQ, g.CNSA2
	}
	if st.HelloRetryRequest {
		res.HRR = true
	}
	res.certs = st.PeerCertificates
	return res
}

// classifyErr maps errors to a short machine-readable kind and a readable message.
func classifyErr(err error, wi *WireInfo) (string, string) {
	msg := err.Error()
	var dnsErr *net.DNSError
	var alertErr tls.AlertError
	var recErr tls.RecordHeaderError
	var proxyErr *ProxyError
	var blockedErr *BlockedError
	switch {
	case errors.As(err, &blockedErr):
		return "blocked", msg
	case errors.As(err, &proxyErr):
		return "proxy", msg
	case errors.As(err, &dnsErr):
		return "dns", "DNS lookup failed: " + dnsErr.Err
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		return "timeout", "timed out"
	case errors.Is(err, syscall.ECONNREFUSED) || isRefusedOS(err):
		return "refused", "connection refused"
	case errors.As(err, &alertErr):
		return "alert", "server sent TLS alert: " + AlertName(uint8(alertErr))
	case wi != nil && wi.AlertSeen:
		return "alert", "server sent TLS alert: " + AlertName(wi.Alert)
	case errors.As(err, &recErr):
		return "not-tls", "server did not respond with TLS"
	case strings.Contains(msg, "protocol version") || strings.Contains(msg, "unsupported versions"):
		return "version", "no common TLS version"
	case strings.Contains(msg, "unsupported curve") || strings.Contains(msg, "CurvePreferences") || strings.Contains(msg, "key share"):
		return "group", "server selected a group that was not offered"
	case errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || isResetOS(err) || strings.Contains(msg, "connection reset"):
		return "reset", "connection closed during handshake"
	}
	return "error", msg
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
