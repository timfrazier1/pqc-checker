package browsers

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"pqc-checker/internal/safefs"
)

func touch(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func labels(ps []Profile) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.Label())
	}
	return out
}

func TestIslandLayouts(t *testing.T) {
	home := t.TempDir()
	safefs.AllowedRoot = home
	island := filepath.Join(home, "Library", "Application Support", "Island")

	t.Run("flat", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "x")
		safefs.AllowedRoot = filepath.Dir(dir)
		touch(t, filepath.Join(dir, "History"))
		ps, probs := profilesFor(Browser{Name: "Island", UserDataDir: dir, Layout: Either})
		if fmt.Sprint(labels(ps)) != "[Island · Default]" || len(probs) != 0 {
			t.Fatalf("got %v %v", labels(ps), probs)
		}
	})

	t.Run("profiles", func(t *testing.T) {
		safefs.AllowedRoot = home
		touch(t, filepath.Join(island, "Default", "History"))
		touch(t, filepath.Join(island, "Profile 2", "History"))
		touch(t, filepath.Join(island, "Profile 10", "History"))
		touch(t, filepath.Join(island, "System Profile", "History")) // internal, skipped
		touch(t, filepath.Join(island, "Default", "Cookies"))        // never listed
		ps, probs := profilesFor(Browser{Name: "Island", UserDataDir: island, Layout: Either})
		want := "[Island · Default Island · Profile 2 Island · Profile 10]"
		if fmt.Sprint(labels(ps)) != want || len(probs) != 0 {
			t.Fatalf("got %v %v, want %s", labels(ps), probs, want)
		}
	})

	t.Run("nested User Data", func(t *testing.T) {
		safefs.AllowedRoot = home
		ud := filepath.Join(island, "User Data")
		touch(t, filepath.Join(ud, "Default", "History"))
		ps, _ := profilesFor(Browser{Name: "Island", UserDataDir: ud, Layout: Profiles})
		if fmt.Sprint(labels(ps)) != "[Island · Default]" {
			t.Fatalf("got %v", labels(ps))
		}
	})

	t.Run("not installed is silent", func(t *testing.T) {
		ps, probs := profilesFor(Browser{Name: "Island", UserDataDir: filepath.Join(home, "nope"), Layout: Either})
		if len(ps) != 0 || len(probs) != 0 {
			t.Fatalf("got %v %v", ps, probs)
		}
	})
}

func TestPermissionDeniedIsReported(t *testing.T) {
	// Pure logic: a permission error is a Denied problem; not-exist is silent.
	if p := problemFor("Island", "", &fs.PathError{Op: "open", Path: "/x", Err: fs.ErrPermission}); p == nil || !p.Denied {
		t.Fatalf("permission error not reported as denied: %+v", p)
	}
	if p := problemFor("Island", "", &fs.PathError{Op: "lstat", Path: "/x", Err: fs.ErrNotExist}); p != nil {
		t.Fatalf("not-exist reported as problem: %+v", p)
	}
	if p := problemFor("Island", "", errors.New("boom")); p == nil || p.Denied {
		t.Fatalf("other error: %+v", p)
	}

	// Real filesystem check (root ignores permissions, so skip there).
	if os.Geteuid() == 0 {
		t.Skip("running as root: file permissions are not enforced")
	}
	home := t.TempDir()
	safefs.AllowedRoot = home
	dir := filepath.Join(home, "Island")
	touch(t, filepath.Join(dir, "Default", "History"))
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	ps, probs := profilesFor(Browser{Name: "Island", UserDataDir: dir, Layout: Either})
	if len(ps) != 0 || len(probs) != 1 || !probs[0].Denied {
		t.Fatalf("got %v %+v, want one denied problem", ps, probs)
	}
}
