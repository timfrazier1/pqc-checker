//go:build windows

package probe

import (
	"fmt"
	"net"
	"net/http"
	"testing"
)

// Native test of PAC evaluation through WinHTTP (runs on the Windows CI
// runner): a local PAC file sends one host DIRECT and everything else to two
// proxies.
func TestWinHTTPResolverEvaluatesPAC(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pac := `function FindProxyForURL(url, host) {
  if (dnsDomainIs(host, "direct.example")) return "DIRECT";
  return "PROXY pac1.corp.example:3128; PROXY pac2.corp.example:3128";
}`
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		fmt.Fprint(w, pac)
	})}
	go srv.Serve(ln)
	defer srv.Close()

	r, err := NewWinHTTPResolver(false, "http://"+ln.Addr().String()+"/proxy.pac")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ps, err := r.Resolve("www.example.com", 443)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(ps) != 2 || ps[0].Host != "pac1.corp.example:3128" || ps[1].Host != "pac2.corp.example:3128" {
		t.Errorf("PAC proxies = %v", ps)
	}
	ps, err = r.Resolve("direct.example", 443)
	if err != nil || len(ps) != 0 {
		t.Errorf("DIRECT host = %v, %v", ps, err)
	}
}

// Reading the user's Internet Options must work without privileges.
func TestReadIEProxySettings(t *testing.T) {
	s, err := ReadIEProxySettings()
	if err != nil {
		t.Fatalf("ReadIEProxySettings: %v", err)
	}
	t.Logf("IE proxy settings on this runner: %+v", s)
	pc, err := DetectProxy("auto")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("DetectProxy(auto) = %s", pc.Display)
}
