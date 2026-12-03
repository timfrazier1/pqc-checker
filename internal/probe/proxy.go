package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"pqc-checker/internal/history"
)

// ProxyError marks failures that happened while talking to the proxy.
type ProxyError struct{ Msg string }

func (e *ProxyError) Error() string { return "proxy: " + e.Msg }

// ProxyConfig describes how outbound connections are made.
type ProxyConfig struct {
	URL        *url.URL `json:"-"`
	Display    string   `json:"display"` // e.g. "direct", "http://proxy:8080 (macOS system)"
	Exceptions []string `json:"-"`
	PACURL     string   `json:"pacUrl,omitempty"` // detected but not evaluated
}

// DetectProxy resolves --proxy: "none", "auto", or an explicit URL.
func DetectProxy(mode string) (ProxyConfig, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "auto":
	case "none", "direct", "off":
		return ProxyConfig{Display: "direct (proxy disabled by --proxy none)"}, nil
	default:
		u, err := parseProxyURL(mode)
		if err != nil {
			return ProxyConfig{}, err
		}
		return ProxyConfig{URL: u, Display: redact(u) + " (--proxy)"}, nil
	}
	// 1) Environment variables.
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if v := os.Getenv(k); v != "" {
			u, err := parseProxyURL(v)
			if err == nil {
				pc := ProxyConfig{URL: u, Display: redact(u) + " ($" + k + ")"}
				pc.Exceptions = splitList(firstEnv("NO_PROXY", "no_proxy"))
				return pc, nil
			}
		}
	}
	// 2) OS system settings (macOS: scutil --proxy).
	if pc, ok := systemProxy(); ok {
		return pc, nil
	}
	return ProxyConfig{Display: "direct"}, nil
}

func parseProxyURL(s string) (*url.URL, error) {
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL %q", s)
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("unsupported proxy scheme %q (only http CONNECT proxies are supported)", u.Scheme)
	}
	if u.Port() == "" {
		u.Host = net.JoinHostPort(u.Hostname(), "8080")
	}
	return u, nil
}

func redact(u *url.URL) string {
	c := *u
	if c.User != nil {
		c.User = url.User("***")
	}
	return c.String()
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

// Bypass reports whether host should be reached directly.
func (pc ProxyConfig) Bypass(host string) bool {
	if pc.URL == nil {
		return true
	}
	for _, e := range pc.Exceptions {
		e = strings.ToLower(strings.TrimSpace(e))
		switch {
		case e == "*":
			return true
		case e == "<local>":
			if !strings.Contains(host, ".") {
				return true
			}
		case strings.HasPrefix(e, "*."):
			if history.MatchAny(host, []string{e}) {
				return true
			}
		case strings.HasPrefix(e, "."):
			if history.MatchAny(host, []string{e}) {
				return true
			}
		default:
			if host == e || strings.HasSuffix(host, "."+e) {
				return true
			}
		}
	}
	return false
}

// NewDialer returns a Dialer honouring the proxy configuration.
func (pc ProxyConfig) NewDialer(connectTimeout time.Duration) Dialer {
	return &proxyDialer{pc: pc, nd: &net.Dialer{Timeout: connectTimeout, KeepAlive: -1}}
}

type proxyDialer struct {
	pc ProxyConfig
	nd *net.Dialer
}

func (p *proxyDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	if p.pc.Bypass(host) {
		return p.nd.DialContext(ctx, network, addr)
	}
	c, err := p.nd.DialContext(ctx, "tcp", p.pc.URL.Host)
	if err != nil {
		return nil, &ProxyError{Msg: "cannot reach proxy " + p.pc.URL.Host + ": " + err.Error()}
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\nUser-Agent: pqc-checker\r\n"
	if u := p.pc.URL.User; u != nil {
		pw, _ := u.Password()
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pw)) + "\r\n"
	}
	req += "\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		c.Close()
		return nil, &ProxyError{Msg: err.Error()}
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		c.Close()
		return nil, &ProxyError{Msg: "bad CONNECT response: " + err.Error()}
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		c.Close()
		return nil, &ProxyError{Msg: "CONNECT " + addr + " refused: " + resp.Status}
	}
	_ = c.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: c, r: br}, nil
	}
	return c, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// parseScutil parses `scutil --proxy` output (macOS).
func parseScutil(out []byte) (ProxyConfig, bool) {
	kv := map[string]string{}
	var exceptions []string
	inExceptions := false
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "ExceptionsList") {
			inExceptions = true
			continue
		}
		if inExceptions {
			if line == "}" {
				inExceptions = false
				continue
			}
			if _, v, ok := strings.Cut(line, ":"); ok {
				exceptions = append(exceptions, strings.TrimSpace(v))
			}
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	pc := ProxyConfig{Exceptions: exceptions}
	if kv["ExcludeSimpleHostnames"] == "1" {
		pc.Exceptions = append(pc.Exceptions, "<local>")
	}
	if kv["ProxyAutoConfigEnable"] == "1" {
		pc.PACURL = kv["ProxyAutoConfigURLString"]
	}
	if kv["HTTPSEnable"] == "1" && kv["HTTPSProxy"] != "" {
		port := kv["HTTPSPort"]
		if port == "" {
			port = "8080"
		}
		u, err := parseProxyURL("http://" + net.JoinHostPort(kv["HTTPSProxy"], port))
		if err == nil {
			pc.URL = u
			pc.Display = redact(u) + " (macOS system proxy)"
			return pc, true
		}
	}
	if pc.PACURL != "" {
		pc.Display = "direct (PAC file configured but not evaluated: " + pc.PACURL + "; use --proxy to set one)"
		return pc, true
	}
	return ProxyConfig{}, false
}
