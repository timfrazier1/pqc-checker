package browsers

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"pqc-checker/internal/history"
)

// DetectChromium finds Chromium-based browsers that are not in the catalog
// by their standard layout: <root>\<Vendor>[\<Product>]\User Data\<profile>\History.
// It exists for enterprise and niche browsers (Island, Prisma Access Browser,
// ...) whose install folders are not documented or vary by version.
//
// Least privilege is unchanged: only directory names are listed (two levels
// below each root), and the only file that can later be opened is a plain
// file named "History", through safefs. Apps that embed WebView2 keep their
// data in "EBWebView" folders, not "User Data", so they are not picked up.
func DetectChromium(roots []string, known []Browser) []Browser {
	knownDirs := map[string]bool{}
	for _, b := range known {
		for _, d := range expandDirs(b.Dirs) {
			knownDirs[strings.ToLower(filepath.Clean(d))] = true
		}
	}
	var out []Browser
	add := func(userData string, parts []string) {
		if knownDirs[strings.ToLower(filepath.Clean(userData))] {
			return
		}
		knownDirs[strings.ToLower(filepath.Clean(userData))] = true
		b := Browser{Engine: history.Chromium, Dirs: []string{userData}, Layout: Profiles, Detected: true}
		b.Name = detectedName(parts)
		b.Family = strings.ToLower(strings.Fields(b.Name)[0])
		if ps, _ := profilesFor(b); len(ps) > 0 {
			out = append(out, b)
		}
	}
	for _, root := range roots {
		if root == "" {
			continue
		}
		for _, l1 := range listDirs(root) {
			if skipDetectDir[strings.ToLower(l1)] {
				continue
			}
			p1 := filepath.Join(root, l1)
			if isDir(filepath.Join(p1, userDataDir)) {
				add(filepath.Join(p1, userDataDir), []string{l1})
			}
			for _, l2 := range listDirs(p1) {
				if isDir(filepath.Join(p1, l2, userDataDir)) {
					add(filepath.Join(p1, l2, userDataDir), []string{l1, l2})
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

const userDataDir = "User Data"

// Large or irrelevant top-level folders that are never browser installs.
var skipDetectDir = map[string]bool{
	"temp": true, "packages": true, "crashdumps": true, "d3dscache": true,
	"connecteddevicesplatform": true, "comms": true,
}

// Product folder names too generic to identify a browser on their own.
var genericProduct = map[string]bool{
	"browser": true, "application": true, "app": true, "chrome": true,
	"chromium": true, "stable": true, "current": true,
}

// detectedName turns the folders above "User Data" into a display name:
// Island\Island -> "Island", Palo Alto Networks\Prisma Access Browser ->
// "Prisma Access Browser", Acme\Browser -> "Acme Browser".
func detectedName(parts []string) string {
	last := parts[len(parts)-1]
	if len(parts) == 2 && genericProduct[strings.ToLower(last)] && !strings.EqualFold(parts[0], last) {
		return parts[0] + " " + last
	}
	return last
}

func listDirs(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out
}

func isDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}
