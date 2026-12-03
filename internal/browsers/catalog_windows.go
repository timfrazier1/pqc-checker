//go:build windows

package browsers

// Known returns the browser catalog for Windows.
func Known(env Env) []Browser { return CatalogWindows(env) }
