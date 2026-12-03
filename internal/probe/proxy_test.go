package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

const scutilSample = `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
    2 : .corp.example.com
  }
  ExcludeSimpleHostnames : 1
  HTTPEnable : 1
  HTTPPort : 3128
  HTTPProxy : proxy.corp.example.com
  HTTPSEnable : 1
  HTTPSPort : 3128
  HTTPSProxy : proxy.corp.example.com
  ProxyAutoConfigEnable : 0
}`

func TestParseScutil(t *testing.T) {
	pc, ok := parseScutil([]byte(scutilSample))
	if !ok || pc.URL == nil || pc.URL.Host != "proxy.corp.example.com:3128" {
		t.Fatalf("parse: %+v ok=%v", pc, ok)
	}
	for host, want := range map[string]bool{
		"printer.local": true, "wiki.corp.example.com": true, "intranet": true, "www.google.com": false,
	} {
		if got := pc.Bypass(host); got != want {
			t.Errorf("Bypass(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestParseScutilPACOnly(t *testing.T) {
	pc, ok := parseScutil([]byte("<dictionary> {\n ProxyAutoConfigEnable : 1\n ProxyAutoConfigURLString : http://pac.corp/proxy.pac\n}"))
	if !ok || pc.URL != nil || pc.PACURL == "" {
		t.Fatalf("PAC parse: %+v", pc)
	}
}

func TestDetectProxyExplicit(t *testing.T) {
	pc, err := DetectProxy("none")
	if err != nil || pc.URL != nil {
		t.Fatalf("none: %+v %v", pc, err)
	}
	pc, err = DetectProxy("http://user:pw@10.0.0.1:8080")
	if err != nil || pc.URL.Host != "10.0.0.1:8080" || pc.Display == "" || contains(pc.Display, "pw") {
		t.Fatalf("explicit: %+v %v", pc, err)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestParseWinProxyList(t *testing.T) {
	cases := map[string]string{
		"proxy.corp:8080": "proxy.corp:8080",
		"http=web.corp:80;https=tls.corp:3128;socks=s:1080": "tls.corp:3128",
		"http=web.corp:80":           "web.corp:80",
		"socks=s:1080":               "",
		"p1.corp:3128; p2.corp:3128": "p1.corp:3128",
		"http://p.corp:8000":         "p.corp:8000",
		"p.corp":                     "p.corp:8080",
	}
	for in, want := range cases {
		got := ParseWinProxyList(in)
		host := ""
		if len(got) > 0 {
			host = got[0].Host
		}
		if host != want {
			t.Errorf("ParseWinProxyList(%q) first = %q, want %q", in, host, want)
		}
	}
	if n := len(ParseWinProxyList("p1.corp:3128; p2.corp:3128")); n != 2 {
		t.Errorf("PAC fallback list length = %d, want 2", n)
	}
}

func TestWindowsStaticProxyBypass(t *testing.T) {
	pc := staticWinConfig("http=web:80;https=proxy.corp:3128", "<local>;*.corp.example.com;10.*;https://*intranet*")
	if pc.URL == nil || pc.URL.Host != "proxy.corp:3128" {
		t.Fatalf("static: %+v", pc)
	}
	for host, want := range map[string]bool{
		"printer":                 true,
		"wiki.corp.example.com":   true,
		"10.20.30.40":             true,
		"myintranet.example.org":  true,
		"www.example.com":         false,
		"110.1.1.1":               false,
		"corp.example.com.evil.x": false,
	} {
		if got := pc.Bypass(host); got != want {
			t.Errorf("Bypass(%q) = %v, want %v", host, got, want)
		}
	}
	if r := pc.Route("www.example.com", 443); len(r) != 1 || r[0].Host != "proxy.corp:3128" {
		t.Errorf("Route external = %v", r)
	}
	if r := pc.Route("10.1.1.1", 443); len(r) != 0 {
		t.Errorf("Route bypassed = %v, want direct", r)
	}
}

func TestPerHostRoutingAndFallback(t *testing.T) {
	static := staticWinConfig("fallback.corp:3128", "")
	static.PerHost = func(host string, port int) ([]*url.URL, error) {
		switch host {
		case "direct.example":
			return nil, nil
		case "broken.example":
			return nil, errors.New("PAC failed")
		}
		return ParseWinProxyList("pac1.corp:8080;pac2.corp:8080"), nil
	}
	if r := static.Route("direct.example", 443); len(r) != 0 {
		t.Errorf("PAC DIRECT not honoured: %v", r)
	}
	if r := static.Route("site.example", 443); len(r) != 2 || r[0].Host != "pac1.corp:8080" {
		t.Errorf("PAC proxies = %v", r)
	}
	if r := static.Route("broken.example", 443); len(r) != 1 || r[0].Host != "fallback.corp:3128" {
		t.Errorf("fallback after PAC error = %v", r)
	}
}

func TestDialerTriesNextProxy(t *testing.T) {
	// First proxy refuses connections; the second accepts CONNECT.
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 1024)
		n, _ := c.Read(buf)
		if strings.HasPrefix(string(buf[:n]), "CONNECT site.example:443 ") {
			c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\nhello"))
		}
	}()
	pc := ProxyConfig{PerHost: func(string, int) ([]*url.URL, error) {
		return ParseWinProxyList(deadAddr + ";" + ln.Addr().String()), nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c, err := pc.NewDialer(4*time.Second).DialContext(ctx, "tcp", "site.example:443")
	if err != nil {
		t.Fatalf("dial via second proxy: %v", err)
	}
	defer c.Close()
	b := make([]byte, 5)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "hello" {
		t.Fatalf("tunnel data = %q, %v", b, err)
	}
}

func TestWildcardMatch(t *testing.T) {
	for _, c := range []struct {
		p, h string
		want bool
	}{
		{"10.*", "10.0.0.1", true}, {"10.*", "110.0.0.1", false}, {"*corp*", "a.corp.b", true},
		{"*.example.com", "a.example.com", true}, {"*.example.com", "example.com", false},
		{"a*b*c", "axxbyyc", true}, {"a*b*c", "axxc", false},
	} {
		if got := wildcardMatch(c.p, c.h); got != c.want {
			t.Errorf("wildcardMatch(%q,%q) = %v", c.p, c.h, got)
		}
	}
}
