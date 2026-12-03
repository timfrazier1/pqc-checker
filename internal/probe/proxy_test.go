package probe

import "testing"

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
