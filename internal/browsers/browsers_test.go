package browsers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqc-checker/internal/history"
	"pqc-checker/internal/safefs"
)

func touch(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func labels(ps []Profile) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.Label())
	}
	return strings.Join(s, "; ")
}

// A fake Windows user tree, discovered with the Windows catalog. (Paths use
// the host separator, so this runs on every OS.)
func TestWindowsCatalogDiscovery(t *testing.T) {
	home := t.TempDir()
	roaming := t.TempDir() // redirected AppData\Roaming outside home
	if err := safefs.Init(home, roaming); err != nil {
		t.Fatal(err)
	}
	la := filepath.Join(home, "AppData", "Local")
	env := Env{Home: home, LocalAppData: la, RoamingAppData: roaming}

	touch(t, filepath.Join(la, "Google", "Chrome", "User Data", "Default", "History"))
	touch(t, filepath.Join(la, "Google", "Chrome", "User Data", "Profile 10", "History"))
	touch(t, filepath.Join(la, "Google", "Chrome", "User Data", "Profile 2", "History"))
	touch(t, filepath.Join(la, "Google", "Chrome", "User Data", "System Profile", "History")) // skipped
	touch(t, filepath.Join(la, "Google", "Chrome", "User Data", "Guest Profile", "History"))  // skipped
	touch(t, filepath.Join(la, "Google", "Chrome SxS", "User Data", "Default", "History"))
	touch(t, filepath.Join(la, "Microsoft", "Edge", "User Data", "Default", "History"))
	touch(t, filepath.Join(la, "Microsoft", "Edge", "User Data", "Default", "Cookies")) // never listed
	touch(t, filepath.Join(la, "BraveSoftware", "Brave-Browser", "User Data", "Default", "History"))
	// Opera: new nested layout and old flat layout (GX)
	touch(t, filepath.Join(roaming, "Opera Software", "Opera Stable", "Default", "History"))
	touch(t, filepath.Join(roaming, "Opera Software", "Opera GX Stable", "History"))
	// Arc: MSIX package folder with a version-specific suffix
	touch(t, filepath.Join(la, "Packages", "TheBrowserCompany.Arc_ttt1ap7aakyb4", "LocalCache", "Local", "Arc", "User Data", "Default", "History"))

	got := labels(discover(CatalogWindows(env), nil))
	want := "Google Chrome · Default; Google Chrome · Profile 2; Google Chrome · Profile 10; " +
		"Chrome Canary · Default; Microsoft Edge · Default; Brave · Default; " +
		"Opera · Default; Opera GX · Default; Arc · Default"
	if got != want {
		t.Errorf("discovered:\n got  %s\n want %s", got, want)
	}
	for _, p := range discover(CatalogWindows(env), nil) {
		if filepath.Base(p.HistoryPath) != "History" || p.Engine != history.Chromium {
			t.Errorf("unexpected source %+v", p)
		}
	}
}

func TestFamilyFilter(t *testing.T) {
	home := t.TempDir()
	if err := safefs.Init(home); err != nil {
		t.Fatal(err)
	}
	env := Env{Home: home}
	as := filepath.Join(home, "Library", "Application Support")
	touch(t, filepath.Join(as, "Google", "Chrome", "Default", "History"))
	touch(t, filepath.Join(as, "Google", "Chrome Beta", "Default", "History"))
	touch(t, filepath.Join(as, "Microsoft Edge", "Default", "History"))
	touch(t, filepath.Join(as, "Microsoft Edge Dev", "Default", "History"))
	touch(t, filepath.Join(as, "com.operasoftware.Opera", "History"))

	cases := map[string]string{
		"chrome":         "Google Chrome · Default; Chrome Beta · Default",
		"edge":           "Microsoft Edge · Default; Edge Dev · Default",
		"edge dev":       "Edge Dev · Default",
		"microsoft edge": "Microsoft Edge · Default",
		"opera":          "Opera · Default",
	}
	for f, want := range cases {
		if got := labels(discover(CatalogDarwin(env), map[string]bool{f: true})); got != want {
			t.Errorf("-browsers %q: got %q, want %q", f, got, want)
		}
	}
}

func TestCatalogsAreWellFormed(t *testing.T) {
	h := t.TempDir()
	env := Env{Home: h, LocalAppData: filepath.Join(h, "AppData", "Local"), RoamingAppData: filepath.Join(h, "AppData", "Roaming")}
	for name, cat := range map[string][]Browser{
		"darwin": CatalogDarwin(env), "windows": CatalogWindows(env), "linux": CatalogLinux(env),
	} {
		names := map[string]bool{}
		for _, b := range cat {
			if b.Name == "" || b.Family == "" || b.Family != strings.ToLower(b.Family) || len(b.Dirs) == 0 {
				t.Errorf("%s: malformed entry %+v", name, b)
			}
			if names[b.Name] {
				t.Errorf("%s: duplicate browser %q", name, b.Name)
			}
			names[b.Name] = true
			if HistoryFile(b.Engine) == "" {
				t.Errorf("%s: %s has no history file for engine %q", name, b.Name, b.Engine)
			}
			for _, d := range b.Dirs {
				if !filepath.IsAbs(d) {
					t.Errorf("%s: relative dir %q", name, d)
				}
			}
		}
		for _, fam := range []string{"chrome", "edge", "brave", "opera", "chromium"} {
			found := false
			for _, f := range Families(cat) {
				found = found || f == fam
			}
			if !found {
				t.Errorf("%s catalog lacks family %q", name, fam)
			}
		}
	}
}
