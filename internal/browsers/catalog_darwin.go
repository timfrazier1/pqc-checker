//go:build darwin

package browsers

// Known returns the browser catalog for macOS.
func Known(env Env) []Browser { return CatalogDarwin(env) }

// DetectRoots: layout-based detection is Windows-only for now.
func DetectRoots(Env) []string { return nil }
