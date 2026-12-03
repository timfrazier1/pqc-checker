// Package report writes the self-contained HTML report plus optional JSON
// and CSV. Nothing in the output identifies the user or the machine: there is
// no username, hostname, file path or full URL - only site hostnames,
// visit counts and dates, browser/profile names, and TLS measurements.
package report

import (
	"bytes"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"pqc-checker/internal/classify"
	"pqc-checker/internal/hostlist"
	"pqc-checker/internal/probe"
	"pqc-checker/internal/scan"
)

//go:embed template.html
var pageTemplate string

// SourceSummary describes one browser profile that was read. It is the same
// record collect writes to its host file.
type SourceSummary = hostlist.Source

// Meta is report-level information.
type Meta struct {
	Tool         string    `json:"tool"`
	Version      string    `json:"version"`
	GeneratedAt  time.Time `json:"generatedAt"`
	LookbackDays int       `json:"lookbackDays"`
	TopN         int       `json:"topN"`
	Policy       string    `json:"policy"`
	Proxy        string    `json:"proxy"`
	Platform     string    `json:"platform"`
	// InternalSuffixes are the extra DNS suffixes treated as internal
	// (from -internal-suffix and this computer's DNS search list).
	InternalSuffixes []string          `json:"internalSuffixes,omitempty"`
	Sources          []SourceSummary   `json:"sources"`
	TotalUnique      int               `json:"totalUnique"`
	SkippedLocal     int               `json:"skippedLocal"`
	SkippedExcl      int               `json:"skippedExcluded"`
	Truncated        int               `json:"truncated"`
	Evaluated        int               `json:"evaluated"`
	DurationSec      float64           `json:"durationSec"`
	ProbesEnabled    bool              `json:"probesEnabled"`
	Labels           map[string]string `json:"labels"`

	// Pace used for the scan (name and one-line description).
	PaceName string `json:"paceName,omitempty"`
	Pace     string `json:"pace,omitempty"`
	// Mode is "one-step" (collect and scan in one run) or "split"
	// (`collect` then `scan`). For split runs, CollectedAt/CollectedOn
	// describe the collect step; GeneratedAt and Platform describe the scan.
	Mode            string    `json:"mode,omitempty"`
	CollectedAt     time.Time `json:"collectedAt,omitempty"`
	CollectedOn     string    `json:"collectedOn,omitempty"`
	InputText       bool      `json:"inputText,omitempty"` // scan input was a plain-text host list
	SkippedInternal int       `json:"skippedInternal,omitempty"`
	// InternalOnly: only internal sites were contacted (-internal-only).
	InternalOnly    bool `json:"internalOnly,omitempty"`
	SkippedExternal int  `json:"skippedExternal,omitempty"`
	// NamedInternalPublic lists sites that look internal by name but
	// resolved to a public address, so -internal-only didn't contact them.
	NamedInternalPublic []string `json:"namedInternalPublic,omitempty"`
}

// Data is the full report payload (also the JSON output).
type Data struct {
	SchemaVersion int           `json:"schemaVersion"`
	Meta          Meta          `json:"meta"`
	Results       []scan.Result `json:"results"`
}

// New assembles report data.
func New(meta Meta, results []scan.Result) Data {
	meta.Labels = classify.Labels
	meta.Evaluated = len(results)
	return Data{SchemaVersion: 1, Meta: meta, Results: results}
}

// WriteHTML renders the self-contained HTML report.
func WriteHTML(w io.Writer, d Data) error {
	js, err := json.Marshal(d) // escapes <, >, & so it is safe inside <script>
	if err != nil {
		return err
	}
	t, err := template.New("report").Parse(pageTemplate)
	if err != nil {
		return err
	}
	return t.Execute(w, struct {
		Title string
		Data  template.JS
	}{
		Title: "PQC Checker report - " + d.Meta.GeneratedAt.Local().Format("2 Jan 2006 15:04"),
		Data:  template.JS(js),
	})
}

// WriteJSON writes the machine-readable report.
func WriteJSON(w io.Writer, d Data) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

// CSVHeader is the column list of the CSV export.
var CSVHeader = []string{
	"host", "port", "visits", "last_visit", "internal", "verdict", "used_pqc", "supports_pqc",
	"cnsa2", "compliant", "key_exchange", "tls_version", "cipher", "hello_retry", "trust",
	"inspection_vendor", "cert_issuer", "cert_signature", "cert_key", "browsers", "priority", "error",
}

// WriteCSV writes one row per host.
func WriteCSV(w io.Writer, d Data) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(CSVHeader); err != nil {
		return err
	}
	for _, r := range d.Results {
		a := r.Probes[probe.KindBrowser]
		var group, ver, cipher, errMsg string
		var hrr bool
		if a != nil {
			group, ver, cipher, hrr = a.Group, a.Version, a.Cipher, a.HRR
			errMsg = a.Error
		}
		var issuer, sig, key string
		if c := r.Trust.Cert; c != nil {
			issuer, sig, key = c.Issuer, c.SigAlg, c.KeyType
		}
		row := []string{
			r.Host, strconv.Itoa(r.Port), strconv.Itoa(r.Visits), r.LastVisit.UTC().Format(time.RFC3339),
			yn(r.Internal), r.Assessment.Verdict, yn(r.Assessment.UsedPQC), yn(r.Assessment.SupportsPQC),
			yn(r.Assessment.CNSA2), yn(r.Assessment.Compliant), group, ver, cipher, yn(hrr), r.Trust.Status,
			r.Trust.Vendor, issuer, sig, key, strings.Join(r.Sources, "; "),
			strconv.FormatFloat(r.Priority, 'f', 1, 64), errMsg,
		}
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func yn(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// csvSafe neutralises spreadsheet formula injection.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// WriteFiles writes report files to dir and returns the HTML path.
func WriteFiles(dir, base string, d Data, withJSON, withCSV bool) (string, []string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", nil, err
	}
	var extra []string
	write := func(name string, fn func(io.Writer, Data) error) (string, error) {
		var buf bytes.Buffer
		if err := fn(&buf, d); err != nil {
			return "", err
		}
		p := filepath.Join(dir, name)
		return p, os.WriteFile(p, buf.Bytes(), 0o600)
	}
	htmlPath, err := write(base+".html", WriteHTML)
	if err != nil {
		return "", nil, err
	}
	if withJSON {
		p, err := write(base+".json", WriteJSON)
		if err != nil {
			return htmlPath, extra, err
		}
		extra = append(extra, p)
	}
	if withCSV {
		p, err := write(base+".csv", WriteCSV)
		if err != nil {
			return htmlPath, extra, err
		}
		extra = append(extra, p)
	}
	return htmlPath, extra, nil
}
