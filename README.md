# PQC Checker 0.1.0

Checks the sites in your browser history for **post-quantum TLS key exchange**
(hybrid ML-KEM, e.g. `X25519MLKEM768`) and produces an HTML report showing:

- the sites you visited (hostnames only), with visit counts and last-visit dates
- which ones **used** post-quantum key exchange with a browser-equivalent handshake
- which ones are **PQC compliant** (support PQ when it is the only option offered)
- CNSA 2.0 (ML-KEM-1024) support, TLS version, cipher, HelloRetryRequest,
  certificate details, internal vs external, TLS-inspection detection,
  and a "fix these first" list with remediation hints

v1 supports **macOS** and **Chromium-based browsers**: Chrome (Stable/Beta/Dev/Canary),
Edge (Stable/Beta/Dev), Brave, Arc, Vivaldi, Opera / Opera GX, Chromium, and
**Island Enterprise Browser** (`~/Library/Application Support/Island`).

## Run it (no admin needed)

```bash
chmod +x pqc-checker-macos-arm64                       # once
xattr -d com.apple.quarantine pqc-checker-macos-arm64  # once, if macOS blocks the download
./pqc-checker-macos-arm64
```

The report opens in your browser when the run finishes. It is saved in `~/PQC Checker Reports/`.

Use `pqc-checker-macos-amd64` on Intel Macs.

### Common options

| Flag | Default | Meaning |
|---|---|---|
| `-days N` | 30 | lookback window |
| `-top N` | 300 | evaluate the N most-visited hosts (0 = all) |
| `-policy hybrid\|cnsa2` | hybrid | what counts as compliant (`cnsa2` = ML-KEM-1024 only) |
| `-internal-suffix a.com,b.net` | | extra domains to treat as internal |
| `-exclude "*.ads.com,tracker.io"` | | hosts to skip |
| `-browsers chrome,edge` | all | limit browsers (`chrome`, `edge`, `brave`, `arc`, `vivaldi`, `opera`, `chromium`, or full names) |
| `-proxy auto\|none\|http://h:p` | auto | `auto` = `$HTTPS_PROXY`, then macOS system proxy |
| `-json`, `-csv` | off | also write JSON / CSV next to the HTML |
| `-out DIR` | `~/PQC Checker Reports` | report folder |
| `-open=false` | | don't open the report |
| `-list-sources` | | show exactly which files would be read, then exit (reads nothing) |
| `-no-probe` | | list hosts only, no network connections |
| `-concurrency N`, `-timeout D` | 16, 8s | probing speed |

## macOS privacy prompts ("would like to access data from other apps")

PQC Checker reads only each browser's `History` file, but macOS privacy protection
(TCC) doesn't grant access per file. It decides per **app and folder**, and for a
command-line tool it charges the access to the **terminal app** you ran it from
(Terminal, iTerm, ...). Some browsers' folders, especially managed enterprise browsers
such as Island, can be covered by this protection. In that case macOS may show a prompt
or a notification pointing to System Settings.

- If you get a prompt, click **Allow** and run PQC Checker again.
- If access is still blocked, the console and the report's **Browsers and profiles
  read** section say *"access blocked by macOS privacy protection"* for that browser,
  and every other browser is still checked. To include it, go to **System Settings →
  Privacy & Security → Full Disk Access**, turn on your terminal app, run again, then
  turn it off. On a company-managed Mac this setting may be locked by IT.
- Or skip that browser, e.g. `-browsers chrome`.

`-list-sources` shows which browsers can and can't be read, without reading anything.

## Least privilege, by design

- **Reads only `History`.** `internal/safefs` is the only code allowed to open
  browser-profile files. It accepts only files named `History` inside your
  home folder (no symlinks) and rejects `Cookies`, `Login Data`, `Web Data`,
  `Local State`, `Preferences`, session files and similar. A test plus a
  source-scanning build gate (`internal/safefs/gate_test.go`) fail the build
  if any other code references those files.
- **Read-only copy.** The history file is copied into a private temp folder (0700),
  opened with SQLite `mode=ro&immutable=1`, and deleted as soon as it has been
  read. The browser's own file is never modified.
- **Minimal data.** Only URL → hostname, visit count and last-visit time are
  read. Page titles and URL paths are never stored. Reports contain no username,
  computer name or file paths.
- **Handshake only.** For each site it does up to four TLS handshakes. No HTTP request is
  sent, there are no cookies or credentials, and each connection closes after the handshake.
- **No admin, no installer, no telemetry.** Runs as you. It writes only to the
  report folder. The only outside program it runs is `/usr/sbin/scutil --proxy`, read-only.

## How sites are tested

| Probe | ClientHello offers | Tells you |
|---|---|---|
| A · Browser-like | X25519MLKEM768, X25519, P-256, P-384 (Chrome/Edge key shares) | **Used PQC** + group negotiated |
| B · PQ-only | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | **PQC compliant** |
| C · CNSA 2.0 | SecP384r1MLKEM1024, MLKEM1024 | ML-KEM-1024 support |
| D · Classical | X25519, P-256, P-384 | baseline / reachability |

Verdicts: **PQC used**, **PQC supported, not preferred**, **Classical only**,
**Legacy TLS (≤ 1.2)**, **Breaks with PQC offer**, **Inspected by proxy**, **Unreachable**.

**TLS inspection.** Each certificate is checked against bundled public roots
(Mozilla) and the macOS trust store. If a public site's certificate chains only
to a locally installed CA, an inspection proxy (Zscaler, Palo Alto, Netskope,
etc.) answered instead of the site. That site is marked *Inspected* because
the result describes the proxy, not the site.

**Limitation.** Browsers don't record which key exchange they used, so "Used
PQC" is measured at scan time with a browser-equivalent handshake.

## Build from source

Requires Go 1.27+ (Go 1.26 has the hybrid groups but not `MLKEM1024`).

```bash
go test ./...
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags "-s -w -X main.version=0.1.0" \
  -o dist/pqc-checker-macos-arm64 ./cmd/pqc-checker
```

Layout:

```
cmd/pqc-checker/     CLI and orchestration
internal/safefs/     the only opener of browser files (allowlist + build gate)
internal/browsers/   Chromium profile discovery (macOS; Linux for dev)
internal/history/    History DB → ranked hostnames (no URLs/titles kept)
internal/probe/      TLS probes, ServerHello/HRR wire parser, proxy/CONNECT
internal/trust/      public-vs-OS trust → public / internal-pki / intercepted
internal/classify/   verdicts, compliance policy, priority, hints, internal tagging
internal/scan/       concurrent per-host pipeline (+ integration tests with local TLS servers)
internal/report/     self-contained HTML (no external resources), JSON, CSV
```

Dependencies: `modernc.org/sqlite` (pure-Go SQLite) and
`golang.org/x/crypto/x509roots/fallback` (Mozilla root bundle). Everything else is the Go standard library.

## Releases and CI

- **CI** (`.github/workflows/ci.yml`) runs on every push to `main` and on pull requests. It checks gofmt,
  runs vet (Linux and macOS targets) and the tests (including the least-privilege safety gate) with `-race`,
  then govulncheck, then cross-compiles the macOS binaries.
- **Release** (`.github/workflows/release.yml`) runs when a version tag is pushed:

  ```bash
  git tag v0.2.0 && git push origin v0.2.0      # use v0.2.0-rc.1 for a pre-release
  ```

  On a macOS runner it tests natively, builds arm64, amd64 and **universal** binaries
  (ad-hoc signed), smoke-tests them, packages each as a `.tar.gz` with README and
  LICENSE, writes `SHA256SUMS.txt`, and publishes a GitHub Release. You can also
  re-run it for an existing tag from the Actions tab ("Run workflow").
- **Dependabot** checks Go modules and GitHub Actions weekly.
  Before a release, refresh the bundled public root CAs by hand:
  `go get golang.org/x/crypto/x509roots/fallback@latest && go mod tidy`.

## License

MIT. See [LICENSE](LICENSE).
