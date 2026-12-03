package probe

import (
	"context"
	"errors"
	"net"
	"testing"
)

func privateOnly(ip net.IP) bool { return ip.IsPrivate() || ip.IsLoopback() }

func fakeLookup(m map[string][]string) func(context.Context, string) ([]net.IPAddr, error) {
	return func(_ context.Context, host string) ([]net.IPAddr, error) {
		ips, ok := m[host]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		var out []net.IPAddr
		for _, s := range ips {
			out = append(out, net.IPAddr{IP: net.ParseIP(s)})
		}
		return out, nil
	}
}

func TestGuardDialerOnlyConnectsToAllowedAddresses(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	var dialed []string
	var d net.Dialer
	g := GuardDialer{
		Allowed: privateOnly,
		Lookup: fakeLookup(map[string][]string{
			"wiki.corp":         {"127.0.0.1"},
			"www.acme.example":  {"203.0.113.10"},              // looks internal by suffix, is public
			"split.acme.com":    {"127.0.0.1", "198.51.100.7"}, // mixed answer
			"rebind.acme.local": {"127.0.0.1"},
		}),
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return d.DialContext(ctx, network, addr)
		},
	}
	ctx := context.Background()

	c, err := g.DialContext(ctx, "tcp", net.JoinHostPort("wiki.corp", port))
	if err != nil {
		t.Fatalf("internal host refused: %v", err)
	}
	c.Close()
	if len(dialed) != 1 || dialed[0] != net.JoinHostPort("127.0.0.1", port) {
		t.Fatalf("dialed %v; must dial the checked IP, not the name", dialed)
	}

	for _, addr := range []string{"www.acme.example:443", "split.acme.com:443", "8.8.8.8:443", "[2001:4860:4860::8888]:443"} {
		dialed = nil
		_, err := g.DialContext(ctx, "tcp", addr)
		var be *BlockedError
		if !errors.As(err, &be) {
			t.Errorf("%s: err = %v, want BlockedError", addr, err)
		}
		if len(dialed) != 0 {
			t.Errorf("%s: dialed %v despite a public address", addr, dialed)
		}
		if kind, _ := classifyErr(err, nil); kind != "blocked" {
			t.Errorf("%s: error kind = %s, want blocked", addr, kind)
		}
	}

	if _, err := g.DialContext(ctx, "tcp", "missing.corp:443"); err == nil {
		t.Error("unresolvable host should fail")
	} else if kind, _ := classifyErr(err, nil); kind != "dns" {
		t.Errorf("unresolvable host error kind = %s, want dns", kind)
	}

	// No Allowed function: refuse everything (fail closed).
	if _, err := (GuardDialer{}).DialContext(ctx, "tcp", "127.0.0.1:"+port); err == nil {
		t.Error("GuardDialer without Allowed must refuse")
	}
}
