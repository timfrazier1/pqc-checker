// Package history reads browser history databases (from the private temp
// copy made by safefs) and reduces them to a ranked list of hostnames.
// Each browser engine has its own reader; all of them return the same
// per-host aggregate so ranking, merging and reporting are engine-agnostic.
//
// Privacy: full URLs are read from the database only long enough to extract
// the hostname; paths, query strings and page titles are never stored,
// returned or written to any output.
package history

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no CGO)
)

// Engine identifies a browser engine family and its history format.
type Engine string

// Supported engines. Gecko (Firefox) and WebKit (Safari) readers are added in
// later versions; Read returns an error for engines without a reader.
const (
	Chromium Engine = "chromium"
)

// Read dispatches to the reader for engine e. dbPath must be the private
// temp copy made by safefs, never the browser's own file.
func Read(e Engine, dbPath string, since time.Time) (map[string]*HostVisits, error) {
	switch e {
	case Chromium:
		return ReadChromium(dbPath, since)
	default:
		return nil, fmt.Errorf("no history reader for browser engine %q", e)
	}
}

// Chromium stores microseconds since 1601-01-01 UTC. The offset to the Unix
// epoch is 11,644,473,600 seconds. (time.Duration can't span 1601→now, so
// the conversion goes through Unix microseconds.)
const chromiumToUnixMicros = 11_644_473_600 * 1_000_000

// ToChromiumTime converts a time to Chromium's microsecond timestamp.
func ToChromiumTime(t time.Time) int64 {
	return t.UnixMicro() + chromiumToUnixMicros
}

// FromChromiumTime converts a Chromium timestamp to time.Time (UTC).
func FromChromiumTime(us int64) time.Time {
	return time.UnixMicro(us - chromiumToUnixMicros).UTC()
}

// ErrUnreadableDB means the History file isn't a standard Chromium SQLite
// database (for example, a browser that encrypts its local data).
var ErrUnreadableDB = errors.New("history file is encrypted or not in Chromium's format")

// HostVisits is the per-host aggregate from one profile.
type HostVisits struct {
	Host      string
	Port      int // 443 unless an explicit https port was used
	Visits    int
	LastVisit time.Time
	SawHTTPS  bool
	SawHTTP   bool
}

// Key identifies a host:port pair.
func (h HostVisits) Key() string { return h.Host + ":" + strconv.Itoa(h.Port) }

// ReadChromium reads visits since `since` from a Chromium History copy and
// aggregates them per host. The database is opened read-only and immutable.
func ReadChromium(dbPath string, since time.Time) (map[string]*HostVisits, error) {
	dsn := "file:" + (&url.URL{Path: dbPath}).EscapedPath() + "?mode=ro&immutable=1"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	// Only three values per URL are read: the URL (for its hostname), the
	// number of visits in the window, and the most recent visit time.
	rows, err := db.Query(`
		SELECT u.url, COUNT(v.id), MAX(v.visit_time)
		FROM visits v JOIN urls u ON u.id = v.url
		WHERE v.visit_time >= ?
		GROUP BY v.url`, ToChromiumTime(since))
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "not a database") || strings.Contains(msg, "encrypted") || strings.Contains(msg, "no such table") {
			return nil, fmt.Errorf("%w: %v", ErrUnreadableDB, err)
		}
		return nil, fmt.Errorf("query history: %w", err)
	}
	defer rows.Close()

	out := map[string]*HostVisits{}
	for rows.Next() {
		var raw string
		var count int
		var last int64
		if err := rows.Scan(&raw, &count, &last); err != nil {
			return nil, err
		}
		host, port, scheme, ok := HostFromURL(raw)
		raw = "" // drop the full URL immediately
		if !ok {
			continue
		}
		key := host + ":" + strconv.Itoa(port)
		hv := out[key]
		if hv == nil {
			hv = &HostVisits{Host: host, Port: port}
			out[key] = hv
		}
		hv.Visits += count
		if t := FromChromiumTime(last); t.After(hv.LastVisit) {
			hv.LastVisit = t
		}
		if scheme == "https" {
			hv.SawHTTPS = true
		} else {
			hv.SawHTTP = true
		}
	}
	return out, rows.Err()
}

// HostFromURL extracts the hostname and TLS port from a history URL.
// Only http/https URLs are kept; http hosts are probed on 443.
func HostFromURL(raw string) (host string, port int, scheme string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", 0, "", false
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", 0, "", false
	}
	host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "", 0, "", false
	}
	port = 443
	if p := u.Port(); p != "" && scheme == "https" {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return "", 0, "", false
		}
		port = n
	}
	return host, port, scheme, true
}

// IsLoopback reports hosts that point at this machine (not evaluated).
func IsLoopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
	}
	return false
}

// Host is the merged, cross-profile view of one host.
type Host struct {
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Visits    int       `json:"visits"`
	LastVisit time.Time `json:"lastVisit"`
	Sources   []string  `json:"sources"` // e.g. "Google Chrome · Default"
	HTTPOnly  bool      `json:"httpOnly"`
}

// Merger combines per-profile aggregates.
type Merger struct {
	hosts map[string]*Host
}

// NewMerger returns an empty Merger.
func NewMerger() *Merger { return &Merger{hosts: map[string]*Host{}} }

// Add merges one profile's aggregates under the given source label.
func (m *Merger) Add(source string, agg map[string]*HostVisits) {
	for key, hv := range agg {
		h := m.hosts[key]
		if h == nil {
			h = &Host{Host: hv.Host, Port: hv.Port, HTTPOnly: true}
			m.hosts[key] = h
		}
		h.Visits += hv.Visits
		if hv.LastVisit.After(h.LastVisit) {
			h.LastVisit = hv.LastVisit
		}
		if hv.SawHTTPS {
			h.HTTPOnly = false
		}
		h.Sources = appendUnique(h.Sources, source)
	}
}

// Selection is the outcome of ranking and filtering.
type Selection struct {
	Hosts         []Host // hosts to evaluate, ranked
	TotalUnique   int    // unique hosts in the lookback window
	SkippedLocal  int    // loopback / this-machine hosts
	SkippedExcl   int    // removed by --exclude
	TruncatedTopN int    // hosts beyond --top
}

// Select ranks hosts by visits (then recency), removes loopback and excluded
// hosts, and keeps the top N (N <= 0 means no limit).
func (m *Merger) Select(topN int, exclude []string) Selection {
	var sel Selection
	sel.TotalUnique = len(m.hosts)
	all := make([]Host, 0, len(m.hosts))
	for _, h := range m.hosts {
		if IsLoopback(h.Host) {
			sel.SkippedLocal++
			continue
		}
		if MatchAny(h.Host, exclude) {
			sel.SkippedExcl++
			continue
		}
		sort.Strings(h.Sources)
		all = append(all, *h)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Visits != all[j].Visits {
			return all[i].Visits > all[j].Visits
		}
		if !all[i].LastVisit.Equal(all[j].LastVisit) {
			return all[i].LastVisit.After(all[j].LastVisit)
		}
		return all[i].Host < all[j].Host
	})
	if topN > 0 && len(all) > topN {
		sel.TruncatedTopN = len(all) - topN
		all = all[:topN]
	}
	sel.Hosts = all
	return sel
}

// MatchAny reports whether host matches any pattern. Patterns are exact
// hostnames, "*.example.com" (subdomains only) or ".example.com"
// (domain and subdomains).
func MatchAny(host string, patterns []string) bool {
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		switch {
		case p == "":
		case strings.HasPrefix(p, "*."):
			if strings.HasSuffix(host, p[1:]) {
				return true
			}
		case strings.HasPrefix(p, "."):
			if host == p[1:] || strings.HasSuffix(host, p) {
				return true
			}
		case host == p:
			return true
		}
	}
	return false
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}
