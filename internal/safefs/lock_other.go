//go:build !windows

package safefs

// isLockErr: POSIX systems have advisory locks only, which never block a
// plain read, so there is nothing to retry.
func isLockErr(error) bool { return false }
