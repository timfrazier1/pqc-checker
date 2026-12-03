package probe

import (
	"context"
	"fmt"
	"net"
	"strings"
)

// BlockedError means GuardDialer refused a destination because at least one
// of its addresses is not internal. No connection was attempted.
type BlockedError struct {
	Host  string
	Addrs []string // the addresses the name resolved to
}

func (e *BlockedError) Error() string {
	if len(e.Addrs) == 0 {
		return "not contacted: " + e.Host + " is not an internal address (-internal-only)"
	}
	return fmt.Sprintf("not contacted: %s resolves to %s, which is not an internal address (-internal-only)", e.Host, strings.Join(e.Addrs, ", "))
}

// GuardDialer connects directly (never through a proxy) and only to
// internal addresses. It resolves the name itself, refuses the destination
// if ANY resolved address fails Allowed, and then dials the checked IP
// addresses, so a later DNS answer can't redirect the connection.
//
// This is the enforcement point for -internal-only: whatever the host list
// or name-based classification says, no TCP connection to a public address
// can leave through this dialer.
type GuardDialer struct {
	// Allowed reports whether an address may be contacted (required).
	Allowed func(net.IP) bool
	// Lookup resolves a hostname. Defaults to net.DefaultResolver.
	Lookup func(ctx context.Context, host string) ([]net.IPAddr, error)
	// Dial connects to a literal IP:port. Defaults to a net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// DialContext implements Dialer.
func (g GuardDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if g.Allowed == nil {
		return nil, &BlockedError{Host: host}
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		lookup := g.Lookup
		if lookup == nil {
			lookup = net.DefaultResolver.LookupIPAddr
		}
		as, err := lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return nil, &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
	}
	var shown []string
	blocked := false
	for _, ip := range ips {
		shown = append(shown, ip.String())
		if !g.Allowed(ip) {
			blocked = true
		}
	}
	if blocked {
		return nil, &BlockedError{Host: host, Addrs: shown}
	}
	dial := g.Dial
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	var lastErr error
	for _, ip := range ips {
		c, err := dial(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}
