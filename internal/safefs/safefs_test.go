package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func setup(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	AllowedRoot = root
	return root
}

func TestForbiddenNamesAreRejected(t *testing.T) {
	root := setup(t)
	prof := filepath.Join(root, "Library", "Application Support", "Google", "Chrome", "Default")
	if err := os.MkdirAll(prof, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range ForbiddenNames {
		p := filepath.Join(prof, name)
		if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := Check(p); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("Check(%q) = %v, want ErrNotAllowed", name, err)
		}
		if _, err := CopyToTemp(p, t.TempDir(), "x"); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("CopyToTemp(%q) = %v, want ErrNotAllowed", name, err)
		}
	}
}

func TestHistoryAllowedAndCopied(t *testing.T) {
	root := setup(t)
	prof := filepath.Join(root, "Chrome", "Default")
	_ = os.MkdirAll(prof, 0o700)
	src := filepath.Join(prof, "History")
	if err := os.WriteFile(src, []byte("sqlite-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	dst, err := CopyToTemp(src, tmp, "Chrome Default")
	if err != nil {
		t.Fatalf("CopyToTemp: %v", err)
	}
	b, _ := os.ReadFile(dst)
	if string(b) != "sqlite-bytes" {
		t.Fatalf("copy mismatch")
	}
	fi, _ := os.Stat(dst)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("copy perms = %v, want 0600", fi.Mode().Perm())
	}
}

func TestOutsideRootAndSymlinkRejected(t *testing.T) {
	root := setup(t)
	outside := t.TempDir()
	p := filepath.Join(outside, "History")
	_ = os.WriteFile(p, []byte("x"), 0o600)
	if err := Check(p); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("outside root: got %v", err)
	}
	// A symlink named History pointing at Cookies must be refused.
	cookies := filepath.Join(root, "Cookies")
	_ = os.WriteFile(cookies, []byte("x"), 0o600)
	link := filepath.Join(root, "sub", "History")
	_ = os.MkdirAll(filepath.Dir(link), 0o700)
	if err := os.Symlink(cookies, link); err != nil {
		t.Skip("symlinks unsupported")
	}
	if err := Check(link); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("symlink: got %v", err)
	}
	if err := Check("relative/History"); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("relative path: got %v", err)
	}
}

func TestRedactRemovesHome(t *testing.T) {
	AllowedRoot = "/Users/tim"
	got := Redact("open /Users/tim/Library/Application Support/Island/Default/History: operation not permitted")
	if got != "open ~/Library/Application Support/Island/Default/History: operation not permitted" {
		t.Fatalf("got %q", got)
	}
}
