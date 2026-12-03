// Package browsers discovers browser profiles for the current user from a
// per-OS catalog (catalog_<os>.go). Discovery only lists directories and
// checks for the presence of an allowed history file (via safefs.Exists,
// which uses Lstat). It never opens any profile file.
package browsers

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"pqc-checker/internal/history"
	"pqc-checker/internal/safefs"
)

// Layout says where profiles live inside a browser's user-data directory.
type Layout int

const (
	// Profiles: "Default", "Profile 1", ... subdirectories (Chrome style).
	Profiles Layout = iota
	// Flat: the profile is the user-data directory itself (older Opera).
	Flat
	// Either: accept a flat profile and/or profile subdirectories (Opera on
	// Windows moved from flat to a "Default" subdirectory).
	Either
)

// Browser describes one browser install location in the catalog.
type Browser struct {
	Name string
	// Family is the short name accepted by -browsers (chrome, edge, ...).
	// Every channel of a browser (Beta, Dev, Canary) shares its family.
	Family string
	Engine history.Engine
	// Dirs are candidate user-data directories. A path element may contain
	// a '*' wildcard (used for MSIX-packaged browsers on Windows); it is
	// expanded by listing the parent directory only.
	Dirs   []string
	Layout Layout
}

// HistoryFile returns the history database name for an engine.
func HistoryFile(e history.Engine) string {
	switch e {
	case history.Chromium:
		return "History"
	}
	return ""
}

// Env holds the per-user base folders a catalog is built from.
type Env struct {
	Home string
	// Windows only: %LOCALAPPDATA% and %APPDATA%. They are normally inside
	// Home but may be redirected (roaming profiles / folder redirection).
	LocalAppData   string
	RoamingAppData string
}

// Profile is one browser profile with a readable history file.
type Profile struct {
	Browser     string         `json:"browser"`
	Family      string         `json:"family"`
	Engine      history.Engine `json:"engine"`
	Profile     string         `json:"profile"`
	HistoryPath string         `json:"-"`
}

// Label is a short display name such as "Google Chrome · Profile 1".
func (p Profile) Label() string {
	if p.Profile == "" {
		return p.Browser
	}
	return p.Browser + " · " + p.Profile
}

// Discover returns every profile with a history file, for the given browsers
// (empty = all). A filter entry matches a browser's family ("edge") or its
// full name ("edge beta", "microsoft edge").
func Discover(env Env, only map[string]bool) []Profile {
	return discover(Known(env), only)
}

func discover(catalog []Browser, only map[string]bool) []Profile {
	var out []Profile
	seen := map[string]bool{}
	for _, b := range catalog {
		if !Matches(b, only) {
			continue
		}
		for _, p := range profilesFor(b) {
			key := strings.ToLower(filepath.Clean(p.HistoryPath))
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, p)
		}
	}
	return out
}

// Matches reports whether b is selected by the -browsers filter.
func Matches(b Browser, only map[string]bool) bool {
	if len(only) == 0 {
		return true
	}
	return only[strings.ToLower(b.Family)] || only[strings.ToLower(b.Name)]
}

// Families lists the distinct -browsers names in the catalog, sorted.
func Families(catalog []Browser) []string {
	m := map[string]bool{}
	for _, b := range catalog {
		m[b.Family] = true
	}
	var out []string
	for f := range m {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

func profilesFor(b Browser) []Profile {
	file := HistoryFile(b.Engine)
	if file == "" {
		return nil
	}
	var out []Profile
	for _, dir := range expandDirs(b.Dirs) {
		if b.Layout == Flat || b.Layout == Either {
			h := filepath.Join(dir, file)
			if safefs.Exists(h) {
				out = append(out, Profile{Browser: b.Name, Family: b.Family, Engine: b.Engine, Profile: "Default", HistoryPath: h})
				if b.Layout == Flat {
					continue
				}
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var sub []Profile
		for _, e := range entries {
			if !e.IsDir() || !isUserProfileDir(e.Name()) {
				continue
			}
			h := filepath.Join(dir, e.Name(), file)
			if safefs.Exists(h) {
				sub = append(sub, Profile{Browser: b.Name, Family: b.Family, Engine: b.Engine, Profile: e.Name(), HistoryPath: h})
			}
		}
		sort.Slice(sub, func(i, j int) bool { return profileOrder(sub[i].Profile) < profileOrder(sub[j].Profile) })
		out = append(out, sub...)
	}
	return out
}

// expandDirs resolves '*' wildcards in catalog paths by listing directories.
// Only directory names are read; nothing is opened.
func expandDirs(dirs []string) []string {
	var out []string
	for _, d := range dirs {
		if d == "" {
			continue
		}
		if !strings.Contains(d, "*") {
			out = append(out, d)
			continue
		}
		matches, err := filepath.Glob(d)
		if err != nil {
			continue
		}
		sort.Strings(matches)
		for _, m := range matches {
			if fi, err := os.Stat(m); err == nil && fi.IsDir() {
				out = append(out, m)
			}
		}
	}
	return out
}

// isUserProfileDir accepts real user profiles and skips Chromium's internal
// System/Guest profiles.
func isUserProfileDir(name string) bool {
	return name == "Default" || strings.HasPrefix(name, "Profile ")
}

func profileOrder(name string) string {
	if name == "Default" {
		return "0"
	}
	// "Profile 2" < "Profile 10"
	n := strings.TrimPrefix(name, "Profile ")
	return "1" + strings.Repeat("0", max(0, 6-len(n))) + n
}
