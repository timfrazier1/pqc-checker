package browsers

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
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

	got := labels(first(discover(CatalogWindows(env), nil)))
	want := "Google Chrome · Default; Google Chrome · Profile 2; Google Chrome · Profile 10; " +
		"Chrome Canary · Default; Microsoft Edge · Default; Brave · Default; " +
		"Opera · Default; Opera GX · Default; Arc · Default"
	if got != want {
		t.Errorf("discovered:\n got  %s\n want %s", got, want)
	}
	for _, p := range first(discover(CatalogWindows(env), nil)) {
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
		if got := labels(first(discover(CatalogDarwin(env), map[string]bool{f: true}))); got != want {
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
		dirs := map[string]bool{}
		for _, b := range cat {
			if b.Name == "" || b.Family == "" || b.Family != strings.ToLower(b.Family) || len(b.Dirs) == 0 {
				t.Errorf("%s: malformed entry %+v", name, b)
			}
			for _, d := range b.Dirs {
				if dirs[d] {
					t.Errorf("%s: folder listed twice: %q", name, d)
				}
				dirs[d] = true
			}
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

func TestDetectUnlistedChromiumBrowsers(t *testing.T) {
	home := t.TempDir()
	if err := safefs.Init(home); err != nil {
		t.Fatal(err)
	}
	la := filepath.Join(home, "AppData", "Local")
	ra := filepath.Join(home, "AppData", "Roaming")
	env := Env{Home: home, LocalAppData: la, RoamingAppData: ra}

	// Known browser: must not be listed twice.
	touch(t, filepath.Join(la, "Google", "Chrome", "User Data", "Default", "History"))
	// Enterprise browsers in folders the catalog doesn't know.
	touch(t, filepath.Join(la, "Island", "Island", "User Data", "Default", "History"))
	touch(t, filepath.Join(la, "Island", "Island", "User Data", "Work Profile", "History")) // non-standard profile name
	touch(t, filepath.Join(la, "Island", "Island", "User Data", "System Profile", "History"))
	touch(t, filepath.Join(la, "Palo Alto Networks", "Prisma Access Browser", "User Data", "Default", "History"))
	touch(t, filepath.Join(ra, "Acme", "Browser", "User Data", "Profile 1", "History"))
	// Not browsers: WebView2 app data, an empty User Data folder, Temp.
	touch(t, filepath.Join(la, "SomeApp", "EBWebView", "Default", "History"))
	if err := os.MkdirAll(filepath.Join(la, "Empty", "User Data", "Default"), 0o700); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(la, "Temp", "x", "User Data", "Default", "History"))

	known := CatalogWindows(env)
	got := labels(first(discover(append(known, DetectChromium([]string{la, ra}, known)...), nil)))
	want := "Google Chrome · Default; Acme Browser · Profile 1; Island · Default; Island · Work Profile; " +
		"Prisma Access Browser · Default"
	if got != want {
		t.Errorf("discovered:\n got  %s\n want %s", got, want)
	}

	det := DetectChromium([]string{la, ra}, known)
	fam := map[string]string{}
	for _, b := range det {
		fam[b.Name] = b.Family
		if !b.Detected || b.Engine != history.Chromium {
			t.Errorf("detected entry %+v", b)
		}
	}
	if fam["Island"] != "island" || fam["Prisma Access Browser"] != "prisma" {
		t.Errorf("families = %v", fam)
	}
	if got := labels(first(discover(det, map[string]bool{"island": true}))); got != "Island · Default; Island · Work Profile" {
		t.Errorf("-browsers island = %q", got)
	}
}

func TestDetectedName(t *testing.T) {
	for _, c := range []struct {
		parts []string
		want  string
	}{
		{[]string{"Island"}, "Island"},
		{[]string{"Island", "Island"}, "Island"},
		{[]string{"Palo Alto Networks", "Prisma Access Browser"}, "Prisma Access Browser"},
		{[]string{"Acme", "Browser"}, "Acme Browser"},
		{[]string{"Acme", "Application"}, "Acme Application"},
	} {
		if got := detectedName(c.parts); got != c.want {
			t.Errorf("detectedName(%v) = %q, want %q", c.parts, got, c.want)
		}
	}
}

func first(ps []Profile, _ []Problem) []Profile { return ps }

func labelList(ps []Profile) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Label())
	}
	return out
}

func island(dir string, layout Layout) Browser {
	return Browser{Name: "Island", Family: "island", Engine: history.Chromium, Dirs: []string{dir}, Layout: layout}
}

func TestDarwinCatalogIncludesIsland(t *testing.T) {
	var got []string
	for _, b := range CatalogDarwin(Env{Home: "/Users/test"}) {
		if b.Name == "Island" {
			got = append(got, b.Dirs...)
		}
	}
	as := filepath.Join("/Users/test", "Library", "Application Support")
	if len(got) != 2 || got[0] != filepath.Join(as, "Island") || got[1] != filepath.Join(as, "Island", "User Data") {
		t.Fatalf("Island entries = %v", got)
	}
}

func TestIslandLayouts(t *testing.T) {
	home := t.TempDir()
	if err := safefs.Init(home); err != nil {
		t.Fatal(err)
	}
	isl := filepath.Join(home, "Library", "Application Support", "Island")

	t.Run("flat", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "x")
		if err := safefs.Init(filepath.Dir(dir)); err != nil {
			t.Fatal(err)
		}
		touch(t, filepath.Join(dir, "History"))
		ps, probs := profilesFor(island(dir, Either))
		if fmt.Sprint(labelList(ps)) != "[Island · Default]" || len(probs) != 0 {
			t.Fatalf("got %v %v", labelList(ps), probs)
		}
	})

	t.Run("profiles", func(t *testing.T) {
		if err := safefs.Init(home); err != nil {
			t.Fatal(err)
		}
		touch(t, filepath.Join(isl, "Default", "History"))
		touch(t, filepath.Join(isl, "Profile 2", "History"))
		touch(t, filepath.Join(isl, "Profile 10", "History"))
		touch(t, filepath.Join(isl, "System Profile", "History")) // internal, skipped
		touch(t, filepath.Join(isl, "Default", "Cookies"))        // never listed
		ps, probs := profilesFor(island(isl, Either))
		want := "[Island · Default Island · Profile 2 Island · Profile 10]"
		if fmt.Sprint(labelList(ps)) != want || len(probs) != 0 {
			t.Fatalf("got %v %v, want %s", labelList(ps), probs, want)
		}
	})

	t.Run("nested User Data", func(t *testing.T) {
		ud := filepath.Join(isl, "User Data")
		touch(t, filepath.Join(ud, "Default", "History"))
		ps, _ := profilesFor(island(ud, Profiles))
		if fmt.Sprint(labelList(ps)) != "[Island · Default]" {
			t.Fatalf("got %v", labelList(ps))
		}
	})

	t.Run("not installed is silent", func(t *testing.T) {
		ps, probs := profilesFor(island(filepath.Join(home, "nope"), Either))
		if len(ps) != 0 || len(probs) != 0 {
			t.Fatalf("got %v %v", ps, probs)
		}
	})
}

func TestPermissionDeniedIsReported(t *testing.T) {
	// Pure logic: a permission error is a Denied problem; not-exist is silent.
	if p := problemFor("Island", "", &fs.PathError{Op: "open", Path: "/x", Err: fs.ErrPermission}); p == nil || !p.Denied {
		t.Fatalf("permission error not reported as denied: %+v", p)
	}
	if p := problemFor("Island", "", &fs.PathError{Op: "lstat", Path: "/x", Err: fs.ErrNotExist}); p != nil {
		t.Fatalf("not-exist reported as problem: %+v", p)
	}
	if p := problemFor("Island", "", errors.New("boom")); p == nil || p.Denied {
		t.Fatalf("other error: %+v", p)
	}

	// Real filesystem check (root ignores permissions; Windows ignores chmod).
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("file permissions are not enforced here")
	}
	home := t.TempDir()
	if err := safefs.Init(home); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, "Island")
	touch(t, filepath.Join(dir, "Default", "History"))
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	ps, probs := profilesFor(island(dir, Either))
	if len(ps) != 0 || len(probs) != 1 || !probs[0].Denied {
		t.Fatalf("got %v %+v, want one denied problem", ps, probs)
	}
}
