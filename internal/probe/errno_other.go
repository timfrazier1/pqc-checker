//go:build !windows

package probe

func isRefusedOS(error) bool { return false }
func isResetOS(error) bool   { return false }
