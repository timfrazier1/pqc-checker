// Package safefs is the ONLY code in PQC Checker that is allowed to open files
// inside browser profiles. It enforces the least-privilege rule: the tool may
// read browser *history* and nothing else. Cookies, saved passwords, autofill,
// session files, encryption keys and preferences are refused by construction.
//
// Rules enforced here:
//   - the file's base name must be exactly one of AllowedNames;
//   - the path must be absolute and inside AllowedRoots (the current user's
//     home and, on Windows, the user's own AppData folders); the final
//     element must be a plain file (no symlink, junction or NTFS stream);
//   - the file is opened O_RDONLY and copied into a private 0700 temp dir;
//     the browser's own file is never written, locked or modified.
package safefs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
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
	"Visited Links", "Favicons", "Bookmarks", "Extension State",
	// Firefox / Gecko
	"key4.db", "key3.db", "logins.json", "logins-backup.json", "cookies.sqlite",
	"formhistory.sqlite", "cert9.db", "cert8.db", "permissions.sqlite",
	"webappsstore.sqlite", "sessionstore.jsonlz4", "signedInUser.json", "prefs.js",
	// Safari / WebKit
	"Cookies.binarycookies", "LastSession.plist", "Bookmarks.plist", "Form Values",
}

// Companions lists, per allowed database name, the suffixes of companion
// files (e.g. a SQLite write-ahead log "-wal") that must be copied with the
// database so the newest records are not lost. A companion is copied only if
// its full name is itself in AllowedNames. Chromium's History uses a rollback
// journal and needs no companion.
var Companions = map[string][]string{}

// MaxCopyBytes caps how much is copied (history DBs are typically < 200 MB).
const MaxCopyBytes = 2 << 30

// Home is the current user's home directory (set by Init).
var Home string

// AllowedRoots are the directory trees file access is confined to: the
// current user's home plus, on Windows, the user's own AppData folders when
// they are redirected outside the home directory. Set by Init (tests may
// override it).
var AllowedRoots []string

// Init confines access to home and the given per-user folders. Empty or
// relative extra roots are ignored, as are roots already inside home.
func Init(home string, extra ...string) error {
	if home == "" || !filepath.IsAbs(home) {
		h, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("cannot determine home directory: %w", err)
		}
		home = h
	}
	Home = filepath.Clean(home)
	AllowedRoots = []string{Home}
	for _, r := range extra {
		if r == "" || !filepath.IsAbs(r) {
			continue
		}
		r = filepath.Clean(r)
		if within(Home, r) || r == Home {
			continue
		}
		AllowedRoots = append(AllowedRoots, r)
	}
	return nil
}

// within reports whether path is strictly inside root. filepath.Rel compares
// case-insensitively on Windows.
func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// ErrNotAllowed is returned for any path that fails the allowlist checks.
var ErrNotAllowed = errors.New("safefs: access to this file is not permitted")

// ErrLocked is returned when the browser holds the history file locked
// (Windows sharing/lock violations) even after retrying.
var ErrLocked = errors.New("the history file is locked by the running browser - close the browser and run PQC Checker again")

// Check validates that path may be read. It does not open the file.
func Check(path string) error {
	if len(AllowedRoots) == 0 {
		return fmt.Errorf("%w: safefs not initialised", ErrNotAllowed)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%w: path must be absolute", ErrNotAllowed)
	}
	clean := filepath.Clean(path)
	if runtime.GOOS == "windows" && strings.Contains(clean[len(filepath.VolumeName(clean)):], ":") {
		// "History:stream" would name an NTFS alternate data stream.
		return fmt.Errorf("%w: alternate data streams are not allowed", ErrNotAllowed)
	}
	if !AllowedNames[filepath.Base(clean)] {
		return fmt.Errorf("%w: %q is not a history file", ErrNotAllowed, filepath.Base(clean))
	}
	inside := false
	for _, root := range AllowedRoots {
		if within(root, clean) {
			inside = true
			break
		}
	}
	if !inside {
		return fmt.Errorf("%w: outside the current user's own folders", ErrNotAllowed)
	}
	fi, err := os.Lstat(clean)
	if err != nil {
		return err
	}
	// Symlinks, Windows junctions/mount points (ModeIrregular) and devices
	// are refused: only a plain file may be read.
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

// CopyToTemp copies an allowed history database, plus any allowed companion
// files that exist (see Companions), into tmpDir and returns the path of the
// private copy. Sources are opened read-only; copying avoids the lock the
// running browser holds and guarantees the originals are untouched. On
// Windows a sharing/lock violation is retried briefly, then ErrLocked is
// returned.
func CopyToTemp(src, tmpDir, name string) (string, error) {
	if err := Check(src); err != nil {
		return "", err
	}
	dst := filepath.Join(tmpDir, sanitize(name)+".sqlite")
	if err := copyWithRetry(filepath.Clean(src), dst); err != nil {
		return "", err
	}
	base := filepath.Base(filepath.Clean(src))
	for _, suffix := range Companions[base] {
		comp := filepath.Clean(src) + suffix
		if !AllowedNames[base+suffix] || Check(comp) != nil {
			continue // absent (or not allowed): nothing to copy
		}
		if err := copyWithRetry(comp, dst+suffix); err != nil {
			RemoveCopy(dst)
			return "", err
		}
	}
	return dst, nil
}

// RemoveCopy deletes a private copy made by CopyToTemp and its companions.
func RemoveCopy(dst string) {
	_ = os.Remove(dst)
	for _, sfx := range []string{"-wal", "-shm", "-journal"} {
		_ = os.Remove(dst + sfx)
	}
}

// lockRetries and lockDelay bound how long a locked file is retried.
var (
	lockRetries = 3
	lockDelay   = 400 * time.Millisecond
)

func copyWithRetry(src, dst string) error {
	var err error
	for attempt := 0; attempt <= lockRetries; attempt++ {
		if attempt > 0 {
			time.Sleep(lockDelay)
		}
		err = copyOnce(src, dst)
		if err == nil || !isLockErr(err) {
			return err
		}
	}
	return fmt.Errorf("%w (%v)", ErrLocked, err)
}

func copyOnce(src, dst string) error {
	in, err := os.OpenFile(src, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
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
	}
	return err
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

// Redact replaces the user's home directory in s with "~" (and any other
// allowed root, e.g. AppData redirected to a network share, with
// "<AppData>") so that error messages written to reports never contain the
// username.
func Redact(s string) string {
	for _, r := range AllowedRoots {
		if r == "" || r == string(filepath.Separator) || r == Home {
			continue
		}
		s = strings.ReplaceAll(s, r, "<AppData>")
	}
	if Home == "" || Home == string(filepath.Separator) {
		return s
	}
	return strings.ReplaceAll(s, Home, "~")
}
