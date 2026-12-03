//go:build !darwin

package probe

// systemProxy: only macOS system proxy settings are read in v1; other
// platforms use environment variables (HTTPS_PROXY / NO_PROXY) or --proxy.
func systemProxy() (ProxyConfig, bool) { return ProxyConfig{}, false }
