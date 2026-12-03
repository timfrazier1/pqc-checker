//go:build darwin

package platform

import (
	"context"
	"os/exec"
	"path/filepath"
	"time"
)

// Env returns the current user's folders.
func Env(home string) UserEnv { return UserEnv{Home: home} }

// DefaultReportDir is ~/PQC Checker Reports.
func DefaultReportDir(home string) string { return filepath.Join(home, ReportFolderName) }

func systemDNSSuffixes() []string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--dns").Output()
	if err != nil {
		return nil
	}
	return ParseScutilDNS(out)
}

// OwnsConsole is false on macOS: Terminal keeps the window open itself.
func OwnsConsole() bool { return false }
