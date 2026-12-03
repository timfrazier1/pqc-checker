// Package hostlist is the hand-off between `pqc-checker collect` and
// `pqc-checker scan`.
//
// collect writes a JSON file of hostnames (never URLs, paths or titles) with
// visit counts and which browsers they came from. scan reads that file, or a
// plain-text list with one host per line, and never touches browser files.
// Because the file can be edited by hand or come from elsewhere, everything
// in it is validated on read.
package hostlist

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"pqc-checker/internal/history"
)

// Format identifies a collect file.
const Format = "pqc-checker-hosts"

// SchemaVersion of the collect file.
const SchemaVersion = 1

// MaxFileSize guards against feeding scan something that isn't a host list.
const MaxFileSize = 32 << 20

// MaxHosts caps one scan input.
const MaxHosts = 50000

// Source describes one browser profile read by collect.
type Source struct {
	Label  string `json:"label"`
	Hosts  int    `json:"hosts"`
	Error  string `json:"error,omitempty"`
	Denied bool   `json:"denied,omitempty"`
}

// File is the collect output.
type File struct {
	Format        string    `json:"format"`
	SchemaVersion int       `json:"schemaVersion"`
	Tool          string    `json:"tool"`
	Version       string    `json:"version"`
	CollectedAt   time.Time `json:"collectedAt"`
	Platform      string    `json:"platform"` // GOOS/GOARCH of the collecting machine
	LookbackDays  int       `json:"lookbackDays"`
	TopN          int       `json:"topN"`
	Sources       []Source  `json:"sources"`
	// InternalSuffixes: -internal-suffix plus the collecting computer's DNS
	// search suffixes, so internal sites are recognized wherever scan runs.
	InternalSuffixes []string       `json:"internalSuffixes,omitempty"`
	TotalUnique      int            `json:"totalUnique"`
	SkippedLocal     int            `json:"skippedLocal"`
	SkippedExcl      int            `json:"skippedExcluded"`
	Truncated        int            `json:"truncated"`
	Hosts            []history.Host `json:"hosts"`

	// FromText is set when the input was a plain-text list (not serialized).
	FromText bool `json:"-"`
}

// Write saves f to path, readable only by the current user (it lists sites
// the user visited). An existing file is replaced.
func Write(path string, f File) error {
	f.Format, f.SchemaVersion = Format, SchemaVersion
	if f.Hosts == nil {
		f.Hosts = []history.Host{}
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pqc-hosts-*.tmp")
	if err != nil {
		return err
	}
	// CreateTemp creates the file with mode 0600. (On Windows the file
	// inherits the ACL of the folder, which is in the user's profile.)
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Read loads a collect file or a plain-text host list. warnings lists
// entries that were dropped and why.
func Read(path string) (f *File, warnings []string, err error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, MaxFileSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > MaxFileSize {
		return nil, nil, fmt.Errorf("%s is larger than %d MB; that doesn't look like a host list", filepath.Base(path), MaxFileSize>>20)
	}
	return Parse(b)
}

// Parse decodes collect JSON (if the content starts with '{') or a text list.
func Parse(b []byte) (*File, []string, error) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) // UTF-8 BOM (Notepad)
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '{' {
		return parseJSON(t)
	}
	return parseText(b)
}

func parseJSON(b []byte) (*File, []string, error) {
	var f File
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&f); err != nil {
		return nil, nil, fmt.Errorf("not a valid PQC Checker host file: %w", err)
	}
	if f.Format != Format {
		return nil, nil, fmt.Errorf("not a PQC Checker host file (format %q)", f.Format)
	}
	if f.SchemaVersion < 1 || f.SchemaVersion > SchemaVersion {
		return nil, nil, fmt.Errorf("host file schema %d isn't supported by this version; use a matching pqc-checker", f.SchemaVersion)
	}
	var warn []string
	seen := map[string]bool{}
	hosts := make([]history.Host, 0, len(f.Hosts))
	for i, h := range f.Hosts {
		host, port, err := normalize(h.Host, h.Port)
		if err != nil {
			warn = append(warn, fmt.Sprintf("host #%d %q skipped: %v", i+1, clip(h.Host), err))
			continue
		}
		key := host + ":" + strconv.Itoa(port)
		if seen[key] {
			continue
		}
		seen[key] = true
		h.Host, h.Port = host, port
		if h.Visits < 0 {
			h.Visits = 0
		}
		hosts = append(hosts, h)
	}
	if len(hosts) > MaxHosts {
		return nil, nil, fmt.Errorf("host file has %d hosts; the limit is %d", len(hosts), MaxHosts)
	}
	f.Hosts = hosts
	f.InternalSuffixes = cleanSuffixes(f.InternalSuffixes)
	return &f, warn, nil
}

func parseText(b []byte) (*File, []string, error) {
	f := &File{Format: Format, SchemaVersion: SchemaVersion, FromText: true}
	var warn []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Allow "host visits" or CSV-ish "host,..." by taking the first field.
		if fs := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == ';' }); len(fs) > 0 {
			line = fs[0]
		}
		host, port, err := parseEntry(line)
		if err != nil {
			warn = append(warn, fmt.Sprintf("line %d %q skipped: %v", n, clip(line), err))
			continue
		}
		key := host + ":" + strconv.Itoa(port)
		if seen[key] {
			continue
		}
		seen[key] = true
		f.Hosts = append(f.Hosts, history.Host{Host: host, Port: port})
		if len(f.Hosts) > MaxHosts {
			return nil, nil, fmt.Errorf("host list has more than %d hosts", MaxHosts)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("reading host list: %w", err)
	}
	f.TotalUnique = len(f.Hosts)
	return f, warn, nil
}

// parseEntry accepts host, host:port, [v6]:port, v6, or an http(s) URL.
func parseEntry(s string) (string, int, error) {
	if strings.Contains(s, "://") {
		host, port, _, ok := history.HostFromURL(s)
		if !ok {
			return "", 0, errors.New("not an http(s) URL")
		}
		return normalize(host, port)
	}
	port := 443
	host := s
	if h, p, err := net.SplitHostPort(s); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil {
			return "", 0, errors.New("invalid port")
		}
		host, port = h, n
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	}
	return normalize(host, port)
}

// normalize validates a hostname (or IP) and port.
func normalize(host string, port int) (string, int, error) {
	if port == 0 {
		port = 443
	}
	if port < 1 || port > 65535 {
		return "", 0, errors.New("port out of range")
	}
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return "", 0, errors.New("empty hostname")
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		host = ip.String()
	} else {
		a, err := idna.Lookup.ToASCII(host)
		if err != nil {
			return "", 0, errors.New("not a valid hostname")
		}
		host = strings.ToLower(a)
		if len(host) > 253 || !validHostname(host) {
			return "", 0, errors.New("not a valid hostname")
		}
	}
	if history.IsLoopback(host) {
		return "", 0, errors.New("points at this computer")
	}
	return host, port, nil
}

func validHostname(h string) bool {
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func cleanSuffixes(in []string) []string {
	var out []string
	for _, s := range in {
		s = strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
		if s == "" || strings.ContainsAny(s, " \t/\\:*") {
			continue
		}
		out = append(out, s)
	}
	return out
}

func clip(s string) string {
	if len(s) > 60 {
		return s[:57] + "..."
	}
	return s
}
