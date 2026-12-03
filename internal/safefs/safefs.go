// Package safefs is the ONLY code in PQC Checker that is allowed to open files
// inside browser profiles. It enforces the least-privilege rule: the tool may
// read browser *history* and nothing else. Cookies, saved passwords, autofill,
// session files, encryption keys and preferences are refused by construction.
//
// Rules enforced here:
//   - the file's base name must be exactly one of AllowedNames;
//   - the path must be absolute, inside AllowedRoot (the current user's home),
//     and must not be (or traverse) a symlink at the final element;
//   - the file is opened O_RDONLY and copied into a private 0700 temp dir;
//     the browser's own file is never written, locked or modified.
package safefs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// AllowedNames is the complete list of browser-profile files the tool may read.
var AllowedNames = map[string]bool{
	"History": true, // Chromium-family browsing history (SQLite)
}

// ForbiddenNames documents sensitive browser files that must never be read.
// They are rejected by the allowlist anyway; this list exists so tests (and
// reviewers) can verify the rejection explicitly.
var ForbiddenNames = []string{
	"Cookies", "Extension Cookies", "Safe Browsing Cookies",
	"Login Data", "Login Data For Account", "Web Data",
	"Local State", "Preferences", "Secure Preferences",
	"Current Session", "Last Session", "Sessions",
	"Network Persistent State", "Trust Tokens", "Shortcuts", "Top Sites",
	"key4.db", "logins.json", "cookies.sqlite", "formhistory.sqlite",
}

// MaxCopyBytes caps how much is copied (history DBs are typically < 200 MB).
const MaxCopyBytes = 2 << 30

// AllowedRoot is the directory tree file access is confined to. It is set to
// the current user's home directory by Init (tests may override it).
var AllowedRoot string

// Init confines access to the current user's home directory.
func Init() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("cannot determine home directory: %w", err)
	}
	AllowedRoot = filepath.Clean(home)
	return nil
}

// ErrNotAllowed is returned for any path that fails the allowlist checks.
var ErrNotAllowed = errors.New("safefs: access to this file is not permitted")

// Check validates that path may be read. It does not open the file.
func Check(path string) error {
	if AllowedRoot == "" {
		return fmt.Errorf("%w: safefs not initialised", ErrNotAllowed)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%w: path must be absolute", ErrNotAllowed)
	}
	clean := filepath.Clean(path)
	if !AllowedNames[filepath.Base(clean)] {
		return fmt.Errorf("%w: %q is not a history file", ErrNotAllowed, filepath.Base(clean))
	}
	rel, err := filepath.Rel(AllowedRoot, clean)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%w: outside the current user's home directory", ErrNotAllowed)
	}
	fi, err := os.Lstat(clean)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: not a regular file", ErrNotAllowed)
	}
	return nil
}

// Exists reports whether an allowed history file exists at path, using Lstat
// only (no open). Used by discovery and --list-sources.
func Exists(path string) bool {
	return Check(path) == nil
}

// NewTempDir creates a private (0700) working directory and returns a cleanup
// function that removes it and everything in it.
func NewTempDir() (string, func(), error) {
	dir, err := os.MkdirTemp("", "pqc-checker-*")
	if err != nil {
		return "", func() {}, err
	}
	_ = os.Chmod(dir, 0o700)
	return dir, func() { _ = os.RemoveAll(dir) }, nil
}

// CopyToTemp copies an allowed history file into tmpDir (read-only open of
// the source) and returns the path of the private copy. Copying avoids the
// lock the running browser holds and guarantees the original is untouched.
func CopyToTemp(src, tmpDir, name string) (string, error) {
	if err := Check(src); err != nil {
		return "", err
	}
	in, err := os.OpenFile(filepath.Clean(src), os.O_RDONLY, 0)
	if err != nil {
		return "", err
	}
	defer in.Close()

	dst := filepath.Join(tmpDir, sanitize(name)+".sqlite")
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	n, err := io.Copy(out, io.LimitReader(in, MaxCopyBytes+1))
	cerr := out.Close()
	if err == nil {
		err = cerr
	}
	if err == nil && n > MaxCopyBytes {
		err = fmt.Errorf("history file larger than %d bytes", int64(MaxCopyBytes))
	}
	if err != nil {
		_ = os.Remove(dst)
		return "", err
	}
	return dst, nil
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "history"
	}
	return b.String()
}

// Redact replaces the user's home directory in s with "~" so that error
// messages written to reports never contain the username.
func Redact(s string) string {
	if AllowedRoot == "" || AllowedRoot == "/" {
		return s
	}
	return strings.ReplaceAll(s, AllowedRoot, "~")
}
