//go:build windows

package safefs

import (
	"errors"

	"golang.org/x/sys/windows"
)

// isLockErr reports Windows sharing/lock violations caused by another
// process (the browser) holding the file.
func isLockErr(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}
