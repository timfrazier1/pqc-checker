// Package browsers discovers Chromium-family browser profiles for the current
// user. Discovery only lists directories and checks for the presence of a
// "History" file (via safefs.Check, which uses Lstat). It never opens
// Local State, Preferences or any other profile file.
package browsers

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"pqc-checker/internal/safefs"
)

// Layout says where a browser keeps its profile(s) under UserDataDir.
type Layout int

const (
	// Profiles: one subfolder per profile ("Default", "Profile 1", ...).
	Profiles Layout = iota
	// Flat: the single profile lives directly in UserDataDir (Opera style).
	Flat
	// Either: accept both a flat History and per-profile subfolders
	// (used where the layout isn't fixed, e.g. Island).
	Either
)

// Browser describes one Chromium-family browser install location.
type Browser struct {
	Name string
	// UserDataDir is the browser's "User Data" directory.
	UserDataDir string
	Layout      Layout
}

// Profile is one browser profile with a readable history file.
type Profile struct {
	Browser     string `json:"browser"`
	Profile     string `json:"profile"`
	HistoryPath string `json:"-"`
}

// Label is a short display name such as "Chrome · Profile 1".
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

// Discover returns every profile with a history file for the given browsers
// (nil = all known browsers), plus problems for installed browsers that could
// not be examined. home is the user's home directory.
func Discover(home string, only map[string]bool) ([]Profile, []Problem) {
	var out []Profile
	var problems []Problem
	seenProblem := map[string]bool{}
	for _, b := range Known(home) {
		if len(only) > 0 && !only[strings.ToLower(b.Name)] && !only[shortName(b.Name)] {
			continue
		}
		ps, probs := profilesFor(b)
		out = append(out, ps...)
		for _, p := range probs {
			if !seenProblem[p.Label()] { // a browser may have two candidate folders
				seenProblem[p.Label()] = true
				problems = append(problems, p)
			}
		}
	}
	return out, problems
}

func shortName(name string) string {
	return strings.ToLower(strings.Fields(name)[0])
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

func profilesFor(b Browser) ([]Profile, []Problem) {
	var out []Profile
	var problems []Problem
	seen := map[string]bool{}
	report := func(p *Problem) {
		if p != nil && !seen[p.Label()] {
			seen[p.Label()] = true
			problems = append(problems, *p)
		}
	}

	// Is the browser installed at all? (Lstat only.)
	if _, err := os.Lstat(b.UserDataDir); err != nil {
		report(problemFor(b.Name, "", err))
		return nil, problems
	}

	if b.Layout == Flat || b.Layout == Either {
		h := filepath.Join(b.UserDataDir, "History")
		err := safefs.Check(h)
		if err == nil {
			out = append(out, Profile{Browser: b.Name, Profile: "Default", HistoryPath: h})
		} else {
			report(problemFor(b.Name, "", err))
		}
		if b.Layout == Flat {
			return out, problems
		}
	}

	entries, err := os.ReadDir(b.UserDataDir)
	if err != nil {
		report(problemFor(b.Name, "", err))
		return out, problems
	}
	var profs []Profile
	for _, e := range entries {
		if !e.IsDir() || !isUserProfileDir(e.Name()) {
			continue
		}
		h := filepath.Join(b.UserDataDir, e.Name(), "History")
		err := safefs.Check(h)
		if err == nil {
			profs = append(profs, Profile{Browser: b.Name, Profile: e.Name(), HistoryPath: h})
		} else {
			report(problemFor(b.Name, e.Name(), err))
		}
	}
	sort.Slice(profs, func(i, j int) bool { return profileOrder(profs[i].Profile) < profileOrder(profs[j].Profile) })
	return append(out, profs...), problems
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
