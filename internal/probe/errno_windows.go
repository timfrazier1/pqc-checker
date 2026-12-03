//go:build windows

package probe

import (
	"errors"

	"golang.org/x/sys/windows"
)

// Winsock reports refused/reset connections with its own error codes, which
// don't match syscall.ECONNREFUSED / ECONNRESET.
func isRefusedOS(err error) bool { return errors.Is(err, windows.WSAECONNREFUSED) }

func isResetOS(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET) || errors.Is(err, windows.WSAECONNABORTED)
}
