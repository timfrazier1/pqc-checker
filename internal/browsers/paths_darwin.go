//go:build darwin

package browsers

import "path/filepath"

// Known returns the Chromium-family browsers supported on macOS.
func Known(home string) []Browser {
	as := filepath.Join(home, "Library", "Application Support")
	return []Browser{
		{Name: "Google Chrome", UserDataDir: filepath.Join(as, "Google", "Chrome")},
		{Name: "Chrome Beta", UserDataDir: filepath.Join(as, "Google", "Chrome Beta")},
		{Name: "Chrome Dev", UserDataDir: filepath.Join(as, "Google", "Chrome Dev")},
		{Name: "Chrome Canary", UserDataDir: filepath.Join(as, "Google", "Chrome Canary")},
		{Name: "Microsoft Edge", UserDataDir: filepath.Join(as, "Microsoft Edge")},
		{Name: "Edge Beta", UserDataDir: filepath.Join(as, "Microsoft Edge Beta")},
		{Name: "Edge Dev", UserDataDir: filepath.Join(as, "Microsoft Edge Dev")},
		{Name: "Brave", UserDataDir: filepath.Join(as, "BraveSoftware", "Brave-Browser")},
		{Name: "Arc", UserDataDir: filepath.Join(as, "Arc", "User Data")},
		{Name: "Vivaldi", UserDataDir: filepath.Join(as, "Vivaldi")},
		{Name: "Opera", UserDataDir: filepath.Join(as, "com.operasoftware.Opera"), Layout: Flat},
		{Name: "Opera GX", UserDataDir: filepath.Join(as, "com.operasoftware.OperaGX"), Layout: Flat},
		{Name: "Chromium", UserDataDir: filepath.Join(as, "Chromium")},
		// Island Enterprise Browser (Chromium-based). Data lives in
		// ~/Library/Application Support/Island; accept a flat History or
		// per-profile folders there, and a nested "User Data" folder.
		{Name: "Island", UserDataDir: filepath.Join(as, "Island"), Layout: Either},
		{Name: "Island", UserDataDir: filepath.Join(as, "Island", "User Data"), Layout: Profiles},
	}
}
