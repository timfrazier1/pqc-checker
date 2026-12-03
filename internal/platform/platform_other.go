//go:build !darwin && !windows

package platform

import "path/filepath"

// Env returns the current user's folders.
func Env(home string) UserEnv { return UserEnv{Home: home} }

// DefaultReportDir is ~/PQC Checker Reports.
func DefaultReportDir(home string) string { return filepath.Join(home, ReportFolderName) }

func systemDNSSuffixes() []string { return ParseResolvConf(readFileQuiet("/etc/resolv.conf")) }

// OwnsConsole is false on Linux.
func OwnsConsole() bool { return false }
