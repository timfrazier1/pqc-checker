//go:build !darwin && !windows

package browsers

// Known returns the browser catalog for Linux and other Unix systems.
func Known(env Env) []Browser { return CatalogLinux(env) }

// DetectRoots: layout-based detection is Windows-only for now.
func DetectRoots(Env) []string { return nil }
