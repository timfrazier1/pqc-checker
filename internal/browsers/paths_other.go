//go:build !darwin

package browsers

import "path/filepath"

// Known returns Chromium-family browser locations for Linux. (v1 targets
// macOS; Linux paths are included for development and testing. Windows
// support is planned for a later version.)
func Known(home string) []Browser {
	cfg := filepath.Join(home, ".config")
	return []Browser{
		{Name: "Google Chrome", UserDataDir: filepath.Join(cfg, "google-chrome")},
		{Name: "Chrome Beta", UserDataDir: filepath.Join(cfg, "google-chrome-beta")},
		{Name: "Microsoft Edge", UserDataDir: filepath.Join(cfg, "microsoft-edge")},
		{Name: "Brave", UserDataDir: filepath.Join(cfg, "BraveSoftware", "Brave-Browser")},
		{Name: "Vivaldi", UserDataDir: filepath.Join(cfg, "vivaldi")},
		{Name: "Opera", UserDataDir: filepath.Join(cfg, "opera"), Layout: Flat},
		{Name: "Chromium", UserDataDir: filepath.Join(cfg, "chromium")},
	}
}
