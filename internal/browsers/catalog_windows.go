//go:build windows

package browsers

// Known returns the browser catalog for Windows.
func Known(env Env) []Browser { return CatalogWindows(env) }

// DetectRoots are the folders searched for Chromium-based browsers that are
// not in the catalog: the user's own Local and Roaming AppData.
func DetectRoots(env Env) []string { return []string{env.LocalAppData, env.RoamingAppData} }
