package main

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"pqc-checker/internal/history"
	"pqc-checker/internal/safefs"
)

func TestDescribeReadErrNeverLeaksHome(t *testing.T) {
	safefs.Home, safefs.AllowedRoots = "/Users/tim", []string{"/Users/tim"}
	cases := []error{
		&fs.PathError{Op: "open", Path: "/Users/tim/Library/Application Support/Island/Default/History", Err: fs.ErrPermission},
		fmt.Errorf("%w: file is not a database", history.ErrUnreadableDB),
		&fs.PathError{Op: "open", Path: "/Users/tim/x/History", Err: fs.ErrInvalid},
	}
	for i, err := range cases {
		msg, denied := describeReadErr(err)
		if strings.Contains(msg, "/Users/tim") || msg == "" {
			t.Errorf("case %d leaks home or is empty: %q", i, msg)
		}
		if denied != (i == 0) {
			t.Errorf("case %d denied = %v", i, denied)
		}
	}
}
