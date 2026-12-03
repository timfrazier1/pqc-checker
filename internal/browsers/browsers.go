// Package browsers discovers Chromium-family browser profiles for the current
// user. Discovery only lists directories and checks for the presence of a
// "History" file (via safefs.Exists, which uses Lstat). It never opens
// Local State, Preferences or any other profile file.
package browsers

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"pqc-checker/internal/safefs"
)

// Browser describes one Chromium-family browser install location.
type Browser struct {
	Name string
	// UserDataDir is the browser's "User Data" directory.
	UserDataDir string
	// Flat means the profile lives directly in UserDataDir (Opera style).
	Flat bool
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

// Discover returns every profile with a history file, for the given browsers
// (nil = all known browsers). home is the user's home directory.
func Discover(home string, only map[string]bool) []Profile {
	var out []Profile
	for _, b := range Known(home) {
		if len(only) > 0 && !only[strings.ToLower(b.Name)] && !only[shortName(b.Name)] {
			continue
		}
		out = append(out, profilesFor(b)...)
	}
	return out
}

func shortName(name string) string {
	return strings.ToLower(strings.Fields(name)[0])
}

func profilesFor(b Browser) []Profile {
	if b.Flat {
		h := filepath.Join(b.UserDataDir, "History")
		if safefs.Exists(h) {
			return []Profile{{Browser: b.Name, Profile: "Default", HistoryPath: h}}
		}
		return nil
	}
	entries, err := os.ReadDir(b.UserDataDir)
	if err != nil {
		return nil
	}
	var out []Profile
	for _, e := range entries {
		if !e.IsDir() || !isUserProfileDir(e.Name()) {
			continue
		}
		h := filepath.Join(b.UserDataDir, e.Name(), "History")
		if safefs.Exists(h) {
			out = append(out, Profile{Browser: b.Name, Profile: e.Name(), HistoryPath: h})
		}
	}
	sort.Slice(out, func(i, j int) bool { return profileOrder(out[i].Profile) < profileOrder(out[j].Profile) })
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
