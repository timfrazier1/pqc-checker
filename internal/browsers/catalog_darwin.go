//go:build darwin

package browsers

// Known returns the browser catalog for macOS.
func Known(env Env) []Browser { return CatalogDarwin(env) }
