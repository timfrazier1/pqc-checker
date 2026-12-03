// Package browsers discovers browser profiles for the current user from a
// per-OS catalog (catalog.go). Discovery only lists directories and checks
// for the presence of an allowed history file (via safefs.Check, which uses
// Lstat). It never opens any profile file.
package browsers

import (
	"errors"
	"io/fs"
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
	// Detected marks a Chromium-based browser found by its folder layout
	// rather than from the catalog (see detect.go).
	Detected bool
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
	Detected    bool           `json:"detected,omitempty"`
	HistoryPath string         `json:"-"`
}

// Label is a short display name such as "Google Chrome · Profile 1".
func (p Profile) Label() string {
	if p.Profile == "" {
		return p.Browser
	}
	return p.Browser + " · " + p.Profile
}

// Problem is a browser (or profile) that is installed but could not be
// examined, e.g. because macOS privacy protection blocked access.
type Problem struct {
	Browser string `json:"browser"`
	Profile string `json:"profile,omitempty"`
	Denied  bool   `json:"denied"` // blocked by OS permissions / privacy protection
	Err     error  `json:"-"`
}

// Label is a short display name such as "Island" or "Island · Default".
func (p Problem) Label() string {
	if p.Profile == "" {
		return p.Browser
	}
	return p.Browser + " · " + p.Profile
}

// Discover returns every profile with a history file, for the given browsers
// (empty = all), plus problems for installed browsers that could not be
// examined. A filter entry matches a browser's family ("edge") or its full
// name ("edge beta", "microsoft edge").
// Catalog entries come first; Chromium-based browsers that aren't in the
// catalog (e.g. enterprise browsers such as Island) are then found by their
// folder layout under the user's AppData (Windows).
func Discover(env Env, only map[string]bool) ([]Profile, []Problem) {
	known := Known(env)
	return discover(append(known, DetectChromium(DetectRoots(env), known)...), only)
}

func discover(catalog []Browser, only map[string]bool) ([]Profile, []Problem) {
	var out []Profile
	var problems []Problem
	seen := map[string]bool{}
	seenProblem := map[string]bool{}
	for _, b := range catalog {
		if !Matches(b, only) {
			continue
		}
		ps, probs := profilesFor(b)
		for _, p := range probs {
			if !seenProblem[p.Label()] { // a browser may have several candidate folders
				seenProblem[p.Label()] = true
				problems = append(problems, p)
			}
		}
		for _, p := range ps {
			key := strings.ToLower(filepath.Clean(p.HistoryPath))
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, p)
		}
	}
	return out, problems
}

// problemFor turns a filesystem error into a Problem, or nil when the error
// simply means "not installed / no history here".
func problemFor(browser, profile string, err error) *Problem {
	switch {
	case err == nil, errors.Is(err, fs.ErrNotExist), errors.Is(err, safefs.ErrNotAllowed) && !errors.Is(err, fs.ErrPermission):
		return nil
	case errors.Is(err, fs.ErrPermission):
		return &Problem{Browser: browser, Profile: profile, Denied: true, Err: err}
	default:
		return &Problem{Browser: browser, Profile: profile, Err: err}
	}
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

func profilesFor(b Browser) ([]Profile, []Problem) {
	file := HistoryFile(b.Engine)
	if file == "" {
		return nil, nil
	}
	var out []Profile
	var problems []Problem
	seen := map[string]bool{}
	report := func(p *Problem) {
		if p != nil && !seen[p.Label()] {
			seen[p.Label()] = true
			problems = append(problems, *p)
		}
	}
	mk := func(profile, h string) Profile {
		return Profile{Browser: b.Name, Family: b.Family, Engine: b.Engine, Profile: profile, Detected: b.Detected, HistoryPath: h}
	}
	for _, dir := range expandDirs(b.Dirs) {
		// Is the browser installed here at all? (Lstat only.)
		if _, err := os.Lstat(dir); err != nil {
			report(problemFor(b.Name, "", err))
			continue
		}
		if b.Layout == Flat || b.Layout == Either {
			h := filepath.Join(dir, file)
			if err := safefs.Check(h); err == nil {
				out = append(out, mk("Default", h))
			} else {
				report(problemFor(b.Name, "", err))
			}
			if b.Layout == Flat {
				continue
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			report(problemFor(b.Name, "", err))
			continue
		}
		var sub []Profile
		for _, e := range entries {
			if !e.IsDir() || !isUserProfileDir(e.Name()) {
				continue
			}
			h := filepath.Join(dir, e.Name(), file)
			if err := safefs.Check(h); err == nil {
				sub = append(sub, mk(e.Name(), h))
			} else {
				report(problemFor(b.Name, e.Name(), err))
			}
		}
		sort.Slice(sub, func(i, j int) bool { return profileOrder(sub[i].Profile) < profileOrder(sub[j].Profile) })
		out = append(out, sub...)
	}
	return out, problems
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

// isUserProfileDir skips Chromium's internal System/Guest profiles. Any other
// subdirectory that holds a History file is a user profile: Chrome names them
// "Default" / "Profile N", but enterprise browsers may use other names.
func isUserProfileDir(name string) bool {
	return name != "System Profile" && name != "Guest Profile" && !strings.HasPrefix(name, ".")
}

func profileOrder(name string) string {
	if name == "Default" {
		return "0"
	}
	if n, ok := strings.CutPrefix(name, "Profile "); ok {
		// "Profile 2" < "Profile 10"
		return "1" + strings.Repeat("0", max(0, 6-len(n))) + n
	}
	return "2" + name
}
