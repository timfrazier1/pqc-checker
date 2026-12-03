//go:build windows

package probe

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The current user's Internet Options proxy settings are read with
// WinHttpGetIEProxyConfigForCurrentUser. When a PAC file or WPAD
// auto-detection is configured, each site's proxy is chosen by
// WinHttpGetProxyForUrl - the same PAC engine Windows uses - so corporate
// PAC environments are handled per site. All calls are read-only and need no
// privileges. winhttp.dll is loaded from System32 only.

var (
	modwinhttp                 = windows.NewLazySystemDLL("winhttp.dll")
	procWinHttpOpen            = modwinhttp.NewProc("WinHttpOpen")
	procWinHttpCloseHandle     = modwinhttp.NewProc("WinHttpCloseHandle")
	procWinHttpSetTimeouts     = modwinhttp.NewProc("WinHttpSetTimeouts")
	procWinHttpGetProxyForUrl  = modwinhttp.NewProc("WinHttpGetProxyForUrl")
	procWinHttpGetIEProxyConfg = modwinhttp.NewProc("WinHttpGetIEProxyConfigForCurrentUser")
	procGlobalFree             = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

const (
	winhttpAccessTypeNoProxy    = 1
	winhttpAccessTypeNamedProxy = 3
	winhttpAutoproxyAutoDetect  = 0x00000001
	winhttpAutoproxyConfigURL   = 0x00000002
	winhttpAutoDetectTypeDHCP   = 0x00000001
	winhttpAutoDetectTypeDNSA   = 0x00000002

	errWinhttpAutodetectionFailed = 12180
	errWinhttpUnableToDownload    = 12167
	errWinhttpBadAutoProxyScript  = 12166
)

// WINHTTP_CURRENT_USER_IE_PROXY_CONFIG
type ieProxyConfig struct {
	AutoDetect    int32
	AutoConfigURL *uint16
	Proxy         *uint16
	ProxyBypass   *uint16
}

// WINHTTP_AUTOPROXY_OPTIONS
type autoProxyOptions struct {
	Flags           uint32
	AutoDetectFlags uint32
	AutoConfigURL   *uint16
	Reserved        uintptr
	Reserved2       uint32
	AutoLogon       int32
}

// WINHTTP_PROXY_INFO
type proxyInfo struct {
	AccessType  uint32
	Proxy       *uint16
	ProxyBypass *uint16
}

func takeString(p *uint16) string {
	if p == nil {
		return ""
	}
	s := windows.UTF16PtrToString(p)
	procGlobalFree.Call(uintptr(unsafe.Pointer(p)))
	return s
}

// IEProxySettings is the current user's Internet Options proxy configuration.
type IEProxySettings struct {
	AutoDetect    bool
	AutoConfigURL string
	Proxy         string
	Bypass        string
}

// ReadIEProxySettings reads the current user's Internet Options proxy settings.
func ReadIEProxySettings() (IEProxySettings, error) {
	if err := procWinHttpGetIEProxyConfg.Find(); err != nil {
		return IEProxySettings{}, err
	}
	var c ieProxyConfig
	r, _, err := procWinHttpGetIEProxyConfg.Call(uintptr(unsafe.Pointer(&c)))
	if r == 0 {
		return IEProxySettings{}, err
	}
	return IEProxySettings{
		AutoDetect:    c.AutoDetect != 0,
		AutoConfigURL: takeString(c.AutoConfigURL),
		Proxy:         takeString(c.Proxy),
		Bypass:        takeString(c.ProxyBypass),
	}, nil
}

func systemProxy() (ProxyConfig, bool) {
	s, err := ReadIEProxySettings()
	if err != nil {
		return ProxyConfig{}, false
	}
	return windowsProxyConfig(s)
}

func windowsProxyConfig(s IEProxySettings) (ProxyConfig, bool) {
	pc := staticWinConfig(s.Proxy, s.Bypass)
	if s.AutoDetect || s.AutoConfigURL != "" {
		res, err := NewWinHTTPResolver(s.AutoDetect, s.AutoConfigURL)
		if err == nil && !res.Available() {
			// "Automatically detect settings" is on by default in Windows, but
			// most networks publish no WPAD file: don't claim a PAC proxy.
			res.Close()
			err = errors.New("no PAC file found")
		}
		if err == nil {
			pc.PerHost = res.Resolve
			pc.PACURL = s.AutoConfigURL
			how := "PAC " + s.AutoConfigURL
			if s.AutoConfigURL == "" {
				how = "auto-detect (WPAD)"
			} else if s.AutoDetect {
				how = "auto-detect (WPAD), then PAC " + s.AutoConfigURL
			}
			d := how + " - evaluated per site by Windows"
			if pc.URL != nil {
				d += "; fallback " + redact(pc.URL)
			}
			pc.Display = d
		}
	}
	if pc.URL == nil && pc.PerHost == nil {
		return ProxyConfig{}, false
	}
	return pc, true
}

// WinHTTPResolver evaluates PAC / WPAD for each site with WinHTTP. Results
// are cached per host:port; calls are serialised (the first call downloads
// the PAC file, later calls are fast).
type WinHTTPResolver struct {
	mu          sync.Mutex
	session     uintptr
	opts        autoProxyOptions
	pacURL      *uint16
	cache       map[string]resolved
	unavailable error // set when discovery or the PAC download failed
}

type resolved struct {
	proxies []*url.URL
	err     error
}

// NewWinHTTPResolver opens a WinHTTP session for proxy resolution.
func NewWinHTTPResolver(autoDetect bool, pacURL string) (*WinHTTPResolver, error) {
	if err := procWinHttpOpen.Find(); err != nil {
		return nil, err
	}
	agent, _ := windows.UTF16PtrFromString("pqc-checker")
	h, _, err := procWinHttpOpen.Call(uintptr(unsafe.Pointer(agent)), winhttpAccessTypeNoProxy, 0, 0, 0)
	if h == 0 {
		return nil, err
	}
	// resolve, connect, send, receive timeouts (ms) for the PAC download.
	procWinHttpSetTimeouts.Call(h, 5000, 5000, 5000, 10000)
	r := &WinHTTPResolver{session: h, cache: map[string]resolved{}}
	r.opts.AutoLogon = 1
	if autoDetect {
		r.opts.Flags |= winhttpAutoproxyAutoDetect
		r.opts.AutoDetectFlags = winhttpAutoDetectTypeDHCP | winhttpAutoDetectTypeDNSA
	}
	if pacURL != "" {
		p, err := windows.UTF16PtrFromString(pacURL)
		if err != nil {
			procWinHttpCloseHandle.Call(h)
			return nil, err
		}
		r.pacURL = p
		r.opts.Flags |= winhttpAutoproxyConfigURL
		r.opts.AutoConfigURL = p
	}
	return r, nil
}

// Available runs PAC discovery once (WPAD lookup and/or PAC download) and
// reports whether a PAC configuration could be loaded. The answer for the
// test URL is cached like any other.
func (r *WinHTTPResolver) Available() bool {
	_, err := r.Resolve("www.example.com", 443)
	if err != nil {
		// Any failure here (no WPAD, PAC download/script error, timeout)
		// disables per-site evaluation so a broken PAC can't slow every probe.
		r.mu.Lock()
		r.unavailable = err
		r.mu.Unlock()
		return false
	}
	return true
}

// Close releases the WinHTTP session.
func (r *WinHTTPResolver) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.session != 0 {
		procWinHttpCloseHandle.Call(r.session)
		r.session = 0
	}
}

// Resolve returns the proxies the PAC/WPAD configuration picks for an https
// connection to host:port (empty = DIRECT).
func (r *WinHTTPResolver) Resolve(host string, port int) ([]*url.URL, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.unavailable != nil {
		return nil, r.unavailable
	}
	key := net.JoinHostPort(host, strconv.Itoa(port))
	if c, ok := r.cache[key]; ok {
		return c.proxies, c.err
	}
	target := "https://" + host + "/"
	if port != 443 {
		target = "https://" + key + "/"
	}
	u16, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return nil, err
	}
	var info proxyInfo
	ok, _, callErr := procWinHttpGetProxyForUrl.Call(r.session, uintptr(unsafe.Pointer(u16)),
		uintptr(unsafe.Pointer(&r.opts)), uintptr(unsafe.Pointer(&info)))
	var res resolved
	if ok == 0 {
		res.err = callErr
		var en syscall.Errno
		if errors.As(callErr, &en) && (en == errWinhttpAutodetectionFailed || en == errWinhttpUnableToDownload || en == errWinhttpBadAutoProxyScript) {
			// No PAC available at all: stop asking (each try can take seconds)
			// and let the static settings apply.
			r.unavailable = callErr
		}
	} else {
		p := takeString(info.Proxy)
		takeString(info.ProxyBypass)
		if info.AccessType == winhttpAccessTypeNamedProxy {
			res.proxies = ParseWinProxyList(p)
		}
	}
	r.cache[key] = res
	return res.proxies, res.err
}
