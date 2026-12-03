package browsers

import (
	"path/filepath"

	"pqc-checker/internal/history"
)

// The catalogs for every OS are compiled on every OS so they can be tested
// anywhere; Known (catalog_<os>.go) picks the one for the running OS.
// To add a browser: add one line here and a case to catalog_test.go.

func chromium(name, family string, layout Layout, dirs ...string) Browser {
	return Browser{Name: name, Family: family, Engine: history.Chromium, Dirs: dirs, Layout: layout}
}

// CatalogDarwin lists the browsers supported on macOS.
func CatalogDarwin(env Env) []Browser {
	as := filepath.Join(env.Home, "Library", "Application Support")
	return []Browser{
		chromium("Google Chrome", "chrome", Profiles, filepath.Join(as, "Google", "Chrome")),
		chromium("Chrome Beta", "chrome", Profiles, filepath.Join(as, "Google", "Chrome Beta")),
		chromium("Chrome Dev", "chrome", Profiles, filepath.Join(as, "Google", "Chrome Dev")),
		chromium("Chrome Canary", "chrome", Profiles, filepath.Join(as, "Google", "Chrome Canary")),
		chromium("Microsoft Edge", "edge", Profiles, filepath.Join(as, "Microsoft Edge")),
		chromium("Edge Beta", "edge", Profiles, filepath.Join(as, "Microsoft Edge Beta")),
		chromium("Edge Dev", "edge", Profiles, filepath.Join(as, "Microsoft Edge Dev")),
		chromium("Edge Canary", "edge", Profiles, filepath.Join(as, "Microsoft Edge Canary")),
		chromium("Brave", "brave", Profiles, filepath.Join(as, "BraveSoftware", "Brave-Browser")),
		chromium("Arc", "arc", Profiles, filepath.Join(as, "Arc", "User Data")),
		chromium("Vivaldi", "vivaldi", Profiles, filepath.Join(as, "Vivaldi")),
		chromium("Opera", "opera", Either, filepath.Join(as, "com.operasoftware.Opera")),
		chromium("Opera GX", "opera", Either, filepath.Join(as, "com.operasoftware.OperaGX")),
		chromium("Chromium", "chromium", Profiles, filepath.Join(as, "Chromium")),
		// Island Enterprise Browser (Chromium-based). Data lives in
		// ~/Library/Application Support/Island; accept a flat History or
		// per-profile folders there, and a nested "User Data" folder.
		chromium("Island", "island", Either, filepath.Join(as, "Island")),
		chromium("Island", "island", Profiles, filepath.Join(as, "Island", "User Data")),
	}
}

// CatalogWindows lists the browsers supported on Windows.
func CatalogWindows(env Env) []Browser {
	la, ra := env.LocalAppData, env.RoamingAppData
	if la == "" {
		la = filepath.Join(env.Home, "AppData", "Local")
	}
	if ra == "" {
		ra = filepath.Join(env.Home, "AppData", "Roaming")
	}
	ud := func(parts ...string) string {
		return filepath.Join(append(append([]string{la}, parts...), "User Data")...)
	}
	return []Browser{
		chromium("Google Chrome", "chrome", Profiles, ud("Google", "Chrome")),
		chromium("Chrome Beta", "chrome", Profiles, ud("Google", "Chrome Beta")),
		chromium("Chrome Dev", "chrome", Profiles, ud("Google", "Chrome Dev")),
		chromium("Chrome Canary", "chrome", Profiles, ud("Google", "Chrome SxS")),
		chromium("Microsoft Edge", "edge", Profiles, ud("Microsoft", "Edge")),
		chromium("Edge Beta", "edge", Profiles, ud("Microsoft", "Edge Beta")),
		chromium("Edge Dev", "edge", Profiles, ud("Microsoft", "Edge Dev")),
		chromium("Edge Canary", "edge", Profiles, ud("Microsoft", "Edge SxS")),
		chromium("Brave", "brave", Profiles, ud("BraveSoftware", "Brave-Browser")),
		chromium("Vivaldi", "vivaldi", Profiles, ud("Vivaldi")),
		chromium("Chromium", "chromium", Profiles, ud("Chromium")),
		chromium("Opera", "opera", Either, filepath.Join(ra, "Opera Software", "Opera Stable")),
		chromium("Opera GX", "opera", Either, filepath.Join(ra, "Opera Software", "Opera GX Stable")),
		// Arc ships as an MSIX package; its data lives in the package's
		// redirected LocalCache. The package suffix varies, hence the wildcard.
		chromium("Arc", "arc", Profiles,
			filepath.Join(la, "Packages", "TheBrowserCompany.Arc_*", "LocalCache", "Local", "Arc", "User Data")),
	}
}

// CatalogLinux lists the browsers supported on Linux (native, Flatpak, Snap).
func CatalogLinux(env Env) []Browser {
	cfg := filepath.Join(env.Home, ".config")
	fp := func(app string, parts ...string) string {
		return filepath.Join(append([]string{env.Home, ".var", "app", app, "config"}, parts...)...)
	}
	return []Browser{
		chromium("Google Chrome", "chrome", Profiles, filepath.Join(cfg, "google-chrome"), fp("com.google.Chrome", "google-chrome")),
		chromium("Chrome Beta", "chrome", Profiles, filepath.Join(cfg, "google-chrome-beta")),
		chromium("Chrome Dev", "chrome", Profiles, filepath.Join(cfg, "google-chrome-unstable")),
		chromium("Microsoft Edge", "edge", Profiles, filepath.Join(cfg, "microsoft-edge"), fp("com.microsoft.Edge", "microsoft-edge")),
		chromium("Edge Beta", "edge", Profiles, filepath.Join(cfg, "microsoft-edge-beta")),
		chromium("Edge Dev", "edge", Profiles, filepath.Join(cfg, "microsoft-edge-dev")),
		chromium("Brave", "brave", Profiles, filepath.Join(cfg, "BraveSoftware", "Brave-Browser"),
			fp("com.brave.Browser", "BraveSoftware", "Brave-Browser"),
			filepath.Join(env.Home, "snap", "brave", "current", ".config", "BraveSoftware", "Brave-Browser")),
		chromium("Vivaldi", "vivaldi", Profiles, filepath.Join(cfg, "vivaldi")),
		chromium("Opera", "opera", Either, filepath.Join(cfg, "opera")),
		chromium("Chromium", "chromium", Profiles, filepath.Join(cfg, "chromium"),
			fp("org.chromium.Chromium", "chromium"),
			filepath.Join(env.Home, "snap", "chromium", "common", "chromium")),
	}
}
