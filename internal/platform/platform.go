// Package platform wraps the few OS-specific facts PQC Checker needs: the
// user's own folders, the default report folder, the DNS search suffixes
// that identify internal hosts, and whether the program owns its console
// window (double-clicked on Windows). Everything here is read-only and needs
// no elevation.
package platform

import (
	"bufio"
	"bytes"
	"os"
	"strings"
)

// ReportFolderName is the folder created for reports.
const ReportFolderName = "PQC Checker Reports"

// UserEnv describes the current user's base folders.
type UserEnv struct {
	Home           string
	LocalAppData   string // Windows only
	RoamingAppData string // Windows only
}

// DNSSuffixes returns this computer's DNS search suffixes, normalised and
// filtered by CleanSuffixes. Errors are ignored: the result is a hint only.
func DNSSuffixes() []string { return CleanSuffixes(systemDNSSuffixes()) }

// CleanSuffixes lower-cases, de-duplicates and filters DNS suffixes. Only
// multi-label suffixes are kept: a single label such as "com" would mark the
// whole Internet internal, and the common private single labels (lan, local,
// corp, ...) are already built in. Reverse-lookup zones are dropped.
func CleanSuffixes(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
		if s == "" || !strings.Contains(s, ".") || strings.HasSuffix(s, ".arpa") || strings.ContainsAny(s, " \t/\\:*") {
			continue
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ParseResolvConf extracts "search" and "domain" entries (Linux).
func ParseResolvConf(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && (f[0] == "search" || f[0] == "domain") {
			out = append(out, f[1:]...)
		}
	}
	return out
}

// ParseScutilDNS extracts "search domain[n] : x" and "domain : x" entries
// from `scutil --dns` output (macOS).
func ParseScutilDNS(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if strings.HasPrefix(k, "search domain[") || k == "domain" {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}

// SplitSuffixList splits a Windows SearchList value ("a.com,b.com" or
// space-separated).
func SplitSuffixList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
}

func readFileQuiet(p string) []byte {
	b, _ := os.ReadFile(p)
	return b
}
