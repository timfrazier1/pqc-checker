//go:build darwin

package browsers

import (
	"path/filepath"
	"testing"
)

func TestDarwinCatalogIncludesIsland(t *testing.T) {
	var got []string
	for _, b := range Known("/Users/test") {
		if b.Name == "Island" {
			got = append(got, b.UserDataDir)
		}
	}
	as := filepath.Join("/Users/test", "Library", "Application Support")
	if len(got) != 2 || got[0] != filepath.Join(as, "Island") || got[1] != filepath.Join(as, "Island", "User Data") {
		t.Fatalf("Island entries = %v", got)
	}
}
