//go:build darwin

package probe

import (
	"context"
	"os/exec"
	"time"
)

// systemProxy reads the macOS system proxy settings with `scutil --proxy`
// (read-only, no privileges required).
func systemProxy() (ProxyConfig, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return ProxyConfig{}, false
	}
	return parseScutil(out)
}
