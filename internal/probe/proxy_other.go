//go:build !darwin && !windows

package probe

// systemProxy: Linux has no single system proxy setting; it uses the
// environment variables (HTTPS_PROXY / NO_PROXY) or --proxy.
func systemProxy() (ProxyConfig, bool) { return ProxyConfig{}, false }
