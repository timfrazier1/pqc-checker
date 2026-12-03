package history

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// makeFixture builds a minimal Chromium-schema History database.
func makeFixture(t *testing.T, visits map[string][]time.Time) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "History.sqlite")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stmts := []string{
		`CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER, last_visit_time INTEGER)`,
		`CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	id := 0
	for u, ts := range visits {
		id++
		if _, err := db.Exec(`INSERT INTO urls(id,url,title,visit_count,last_visit_time) VALUES(?,?,?,?,0)`, id, u, "SECRET TITLE", len(ts)); err != nil {
			t.Fatal(err)
		}
		for _, tm := range ts {
			if _, err := db.Exec(`INSERT INTO visits(url,visit_time) VALUES(?,?)`, id, ToChromiumTime(tm)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return p
}

func TestChromiumEpochRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 3, 15, 4, 5, 123000, time.UTC)
	if got := FromChromiumTime(ToChromiumTime(now)); !got.Equal(now) {
		t.Fatalf("round trip: %v != %v", got, now)
	}
	// Known value: 13_000_000_000_000_000 µs ≈ 2012-12-15.
	if y := FromChromiumTime(13_000_000_000_000_000).Year(); y != 2012 {
		t.Fatalf("epoch year = %d", y)
	}
}

func TestReadChromiumWindowAndAggregation(t *testing.T) {
	now := time.Now().UTC()
	old := now.AddDate(0, 0, -45)
	p := makeFixture(t, map[string][]time.Time{
		"https://mail.example.com/inbox?id=1": {now, now.Add(-time.Hour)},
		"https://mail.example.com/other/path": {now.Add(-2 * time.Hour)},
		"http://plain.example.org/":           {now},
		"https://app.example.net:8443/x":      {now},
		"https://stale.example.com/":          {old},
		"chrome://settings/":                  {now},
		"file:///Users/tim/secret.pdf":        {now},
		"https://WWW.Example.COM./Case":       {now},
	})
	got, err := ReadChromium(p, now.AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	if hv := got["mail.example.com:443"]; hv == nil || hv.Visits != 3 || !hv.SawHTTPS {
		t.Errorf("mail.example.com aggregate wrong: %+v", hv)
	}
	if hv := got["plain.example.org:443"]; hv == nil || !hv.SawHTTP || hv.SawHTTPS {
		t.Errorf("http host wrong: %+v", hv)
	}
	if got["app.example.net:8443"] == nil {
		t.Errorf("explicit https port lost")
	}
	if got["www.example.com:443"] == nil {
		t.Errorf("host not normalised")
	}
	if got["stale.example.com:443"] != nil {
		t.Errorf("visit outside lookback window included")
	}
	if len(got) != 4 {
		t.Errorf("got %d hosts, want 4: %v", len(got), keys(got))
	}
}

func TestSelectRankingTopNAndFilters(t *testing.T) {
	now := time.Now()
	m := NewMerger()
	m.Add("Chrome · Default", map[string]*HostVisits{
		"a.com:443":     {Host: "a.com", Port: 443, Visits: 5, LastVisit: now, SawHTTPS: true},
		"b.com:443":     {Host: "b.com", Port: 443, Visits: 9, LastVisit: now, SawHTTPS: true},
		"localhost:443": {Host: "localhost", Port: 443, Visits: 99, LastVisit: now},
		"ads.x.com:443": {Host: "ads.x.com", Port: 443, Visits: 50, LastVisit: now},
	})
	m.Add("Edge · Default", map[string]*HostVisits{
		"a.com:443": {Host: "a.com", Port: 443, Visits: 6, LastVisit: now, SawHTTPS: true},
		"c.com:443": {Host: "c.com", Port: 443, Visits: 1, LastVisit: now, SawHTTP: true},
	})
	sel := m.Select(2, []string{"*.x.com"})
	if len(sel.Hosts) != 2 || sel.Hosts[0].Host != "a.com" || sel.Hosts[1].Host != "b.com" {
		t.Fatalf("ranking wrong: %+v", sel.Hosts)
	}
	if sel.Hosts[0].Visits != 11 || len(sel.Hosts[0].Sources) != 2 {
		t.Errorf("merge wrong: %+v", sel.Hosts[0])
	}
	if sel.SkippedLocal != 1 || sel.SkippedExcl != 1 || sel.TruncatedTopN != 1 || sel.TotalUnique != 5 {
		t.Errorf("counters wrong: %+v", sel)
	}
}

func keys(m map[string]*HostVisits) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}

func TestEncryptedOrForeignHistoryIsReportedClearly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "History.sqlite")
	junk := make([]byte, 8192)
	for i := range junk {
		junk[i] = byte(i*7 + 3)
	}
	if err := os.WriteFile(p, junk, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := ReadChromium(p, time.Now().AddDate(0, 0, -30))
	if !errors.Is(err, ErrUnreadableDB) {
		t.Fatalf("got %v, want ErrUnreadableDB", err)
	}
}
