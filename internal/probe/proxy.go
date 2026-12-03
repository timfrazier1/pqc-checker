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
	"strconv"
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
	PACURL     string   `json:"pacUrl,omitempty"`
	// PerHost, when set, chooses the proxy for each site (Windows evaluates
	// PAC / WPAD this way). It returns the proxies to try in order; an empty
	// list means connect directly. On error the static URL/Exceptions apply.
	PerHost func(host string, port int) ([]*url.URL, error) `json:"-"`
}

// Route returns the proxies to try for host:port, in order. Empty = direct.
func (pc ProxyConfig) Route(host string, port int) []*url.URL {
	if pc.PerHost != nil {
		if ps, err := pc.PerHost(host, port); err == nil {
			return ps
		}
	}
	if pc.Bypass(host) {
		return nil
	}
	return []*url.URL{pc.URL}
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
	// 2) OS system settings (macOS: scutil --proxy; Windows: the user's
	// Internet Options, with PAC / WPAD evaluated per site by WinHTTP).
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
		case strings.HasPrefix(e, "*.") && !strings.Contains(e[2:], "*"):
			if history.MatchAny(host, []string{e}) {
				return true
			}
		case strings.Contains(e, "*"):
			// Windows-style patterns such as "10.*" or "*corp*".
			if wildcardMatch(e, host) {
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
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	proxies := p.pc.Route(host, port)
	if len(proxies) == 0 {
		return p.nd.DialContext(ctx, network, addr)
	}
	var lastErr error
	for _, pu := range proxies {
		c, err := p.connectVia(ctx, pu, addr)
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

func (p *proxyDialer) connectVia(ctx context.Context, pu *url.URL, addr string) (net.Conn, error) {
	c, err := p.nd.DialContext(ctx, "tcp", pu.Host)
	if err != nil {
		return nil, &ProxyError{Msg: "cannot reach proxy " + pu.Host + ": " + err.Error()}
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\nUser-Agent: pqc-checker\r\n"
	if u := pu.User; u != nil {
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
		return nil, &ProxyError{Msg: "bad CONNECT response from " + pu.Host + ": " + err.Error()}
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		c.Close()
		return nil, &ProxyError{Msg: "CONNECT " + addr + " refused by " + pu.Host + ": " + resp.Status}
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

// wildcardMatch matches host against a pattern where '*' matches any run of
// characters (Windows proxy-bypass semantics). Case-insensitive.
func wildcardMatch(pattern, host string) bool {
	pattern, host = strings.ToLower(pattern), strings.ToLower(host)
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(host, parts[0]) {
		return false
	}
	host = host[len(parts[0]):]
	for i, part := range parts[1:] {
		if i == len(parts)-2 {
			return strings.HasSuffix(host, part)
		}
		idx := strings.Index(host, part)
		if idx < 0 {
			return false
		}
		host = host[idx+len(part):]
	}
	return true
}

// ParseWinProxyList parses a Windows proxy string as stored in Internet
// Options or returned by WinHTTP: entries separated by ';' or whitespace,
// each "host:port", "scheme://host:port" or "proto=host:port". For TLS
// probing the https= entry is preferred, then an unqualified entry, then
// http=. socks= and ftp= entries are ignored (only HTTP CONNECT proxies are
// supported). The result keeps the order of preference.
func ParseWinProxyList(s string) []*url.URL {
	var https, plain, httpOnly []*url.URL
	for _, e := range strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == ' ' || r == '\t' }) {
		proto, val, hasProto := strings.Cut(e, "=")
		if !hasProto {
			val, proto = e, ""
		}
		if strings.HasPrefix(strings.ToLower(val), "socks") {
			continue
		}
		u, err := parseProxyURL(val)
		if err != nil {
			continue
		}
		switch strings.ToLower(proto) {
		case "https":
			https = append(https, u)
		case "":
			plain = append(plain, u)
		case "http":
			httpOnly = append(httpOnly, u)
		}
	}
	return append(append(https, plain...), httpOnly...)
}

// ParseWinBypass splits a Windows ProxyOverride / bypass list
// ("<local>;*.corp.com;10.*") into Bypass exceptions.
func ParseWinBypass(s string) []string {
	var out []string
	for _, e := range strings.FieldsFunc(s, func(r rune) bool { return r == ';' || r == ' ' || r == '\t' || r == ',' }) {
		e = strings.TrimSpace(e)
		if i := strings.Index(e, "://"); i >= 0 {
			e = e[i+3:]
		}
		if e != "" {
			out = append(out, e)
		}
	}
	return out
}

// staticWinConfig builds the static part of a Windows proxy configuration.
func staticWinConfig(proxy, bypass string) ProxyConfig {
	pc := ProxyConfig{Display: "direct"}
	if ps := ParseWinProxyList(proxy); len(ps) > 0 {
		pc.URL = ps[0]
		pc.Exceptions = ParseWinBypass(bypass)
		pc.Display = redact(ps[0]) + " (Windows system proxy)"
	}
	return pc
}
