package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func setup(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := Init(root); err != nil {
		t.Fatal(err)
	}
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
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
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

func TestExtraRootsForRedirectedAppData(t *testing.T) {
	home := t.TempDir()
	roaming := t.TempDir() // e.g. AppData redirected to a network share
	if err := Init(home, roaming, filepath.Join(home, "AppData", "Local"), "relative\\path", ""); err != nil {
		t.Fatal(err)
	}
	if len(AllowedRoots) != 2 {
		t.Fatalf("AllowedRoots = %v, want home + redirected roaming only", AllowedRoots)
	}
	p := filepath.Join(roaming, "Opera Software", "Opera Stable", "History")
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	_ = os.WriteFile(p, []byte("x"), 0o600)
	if err := Check(p); err != nil {
		t.Errorf("history in redirected AppData rejected: %v", err)
	}
	other := filepath.Join(t.TempDir(), "History")
	_ = os.WriteFile(other, []byte("x"), 0o600)
	if err := Check(other); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("unrelated folder accepted: %v", err)
	}
}

func TestRootItselfAndParentEscapesRejected(t *testing.T) {
	root := setup(t)
	for _, p := range []string{
		filepath.Join(root, "..", "History"),
		filepath.Join(root, "a", "..", "..", "History"),
	} {
		if err := Check(p); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("Check(%q) = %v, want ErrNotAllowed", p, err)
		}
	}
}

func TestCompanionsCopiedOnlyWhenAllowed(t *testing.T) {
	root := setup(t)
	// Simulate a WAL-mode engine (as Firefox/Safari will need) by allowing a
	// test database name and its -wal companion for this test only.
	AllowedNames["test.sqlite"] = true
	AllowedNames["test.sqlite-wal"] = true
	Companions["test.sqlite"] = []string{"-wal", "-shm"}
	t.Cleanup(func() {
		delete(AllowedNames, "test.sqlite")
		delete(AllowedNames, "test.sqlite-wal")
		delete(Companions, "test.sqlite")
	})
	src := filepath.Join(root, "prof", "test.sqlite")
	_ = os.MkdirAll(filepath.Dir(src), 0o700)
	_ = os.WriteFile(src, []byte("db"), 0o600)
	_ = os.WriteFile(src+"-wal", []byte("wal"), 0o600)
	_ = os.WriteFile(src+"-shm", []byte("shm"), 0o600) // not allowed: must not be copied
	tmp := t.TempDir()
	dst, err := CopyToTemp(src, tmp, "p1")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst + "-wal"); string(b) != "wal" {
		t.Errorf("WAL companion not copied")
	}
	if _, err := os.Stat(dst + "-shm"); err == nil {
		t.Errorf("non-allowlisted companion was copied")
	}
	RemoveCopy(dst)
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Errorf("RemoveCopy left %d files", len(entries))
	}
}

func TestHistoryHasNoCompanions(t *testing.T) {
	if len(Companions["History"]) != 0 {
		t.Fatalf("Chromium History must not pull in other files: %v", Companions["History"])
	}
}

func TestRedactRemovesHome(t *testing.T) {
	Home, AllowedRoots = "/Users/tim", []string{"/Users/tim", "/net/profiles/tim/Roaming"}
	t.Cleanup(func() { Home, AllowedRoots = "", nil })
	got := Redact("open /Users/tim/Library/Application Support/Island/Default/History: operation not permitted")
	if got != "open ~/Library/Application Support/Island/Default/History: operation not permitted" {
		t.Fatalf("got %q", got)
	}
	if got := Redact("open /net/profiles/tim/Roaming/Opera Software/History: denied"); got != "open <AppData>/Opera Software/History: denied" {
		t.Fatalf("redirected root: got %q", got)
	}
}
