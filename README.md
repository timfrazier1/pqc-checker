# PQC Checker 0.3.0

Checks the sites in your browser history for **post-quantum TLS key exchange**
(hybrid ML-KEM, e.g. `X25519MLKEM768`) and produces an HTML report showing:

- the sites you visited (hostnames only), with visit counts and last-visit dates
- which ones **used** post-quantum key exchange with a browser-equivalent handshake
- which ones are **PQC compliant** (support PQ when it is the only option offered)
- CNSA 2.0 (ML-KEM-1024) support, TLS version, cipher, HelloRetryRequest,
  certificate details, internal vs external, TLS-inspection detection,
  and a "fix these first" list with remediation hints

Runs on **Windows 10/11**, **macOS** and **Linux** (x64 and ARM64) and reads
**Chromium-based browsers**:

| Browser | Windows | macOS | Linux |
|---|---|---|---|
| Chrome (Stable/Beta/Dev/Canary) | ✓ | ✓ | ✓ (no Canary) |
| Edge (Stable/Beta/Dev/Canary) | ✓ | ✓ | ✓ (no Canary) |
| Brave, Vivaldi, Opera, Chromium | ✓ (+ Opera GX) | ✓ (+ Opera GX) | ✓ (incl. Flatpak/Snap) |
| Arc | ✓ (Microsoft Store package) | ✓ | |
| Island Enterprise Browser | ✓ auto-detected | ✓ (`~/Library/Application Support/Island`) | |
| Other Chromium-based browsers (e.g. Prisma Access Browser) | ✓ auto-detected | | |

**Auto-detection (Windows):** Chromium-based browsers that aren't in the list
above are found by their standard folder layout,
`%LOCALAPPDATA%` or `%APPDATA%` → `<Vendor>\[<Product>\]User Data\<profile>\History`.
Only folder names are listed, and the only file opened is still `History`.
`-list-sources` marks these as "auto-detected"; filter with
`-browsers island` (the first word of the detected name).

Firefox and Safari (opt-in) are planned (v0.4 and v0.5).

## Run it (no admin needed)

**Windows:** unzip the release and double-click `pqc-checker.exe`, or run it from
PowerShell (`.\pqc-checker.exe -h` for options). The window stays open until you
press Enter. It isn't code-signed yet, so SmartScreen may say "Windows protected
your PC": choose **More info → Run anyway**. The report is saved in
`Documents\PQC Checker Reports\`.

**macOS:**

```bash
tar -xzf pqc-checker-<version>-macos-universal.tar.gz && cd pqc-checker-<version>-macos-universal
xattr -d com.apple.quarantine pqc-checker 2>/dev/null   # once: the binary is not notarized
./pqc-checker
```

**Linux:** `./pqc-checker` from the extracted `.tar.gz`.

The report opens in your browser when the run finishes. On macOS and Linux it is
saved in `~/PQC Checker Reports/`.

## Corporate use: two steps and a gentle pace

Reading browser databases and then connecting to hundreds of sites from the
same program is what infostealers do, so EDR tools may stop a one-step run (on
macOS, CrowdStrike Falcon has flagged it as attempted exfiltration). Split the
work so each step does only one of those things, and so you can see exactly
which sites will be contacted before anything connects:

```bash
./pqc-checker collect                     # reads history, writes a host list; NO network connections
./pqc-checker scan -in "<host list>" -dry-run   # shows what would be contacted; connects to nothing
./pqc-checker scan -in "<host list>"      # tests the sites; never opens browser files
```

- **`collect`** reads only the `History` files and writes
  `pqc-hosts-<date>.json` to the report folder: hostnames (never URLs), visit
  counts, last visits, which browsers they came from, and this computer's
  internal DNS suffixes. It makes no DNS lookups and opens no sockets. The file
  is readable only by you, because it lists sites you visited. It prints the
  exact `scan` commands to run next.
- **Review or edit the list.** Delete sites you don't want contacted, or use
  `scan -exclude`. `scan` also accepts a plain-text file with one `host`,
  `host:port` or URL per line (`#` starts a comment), so you can test lists
  from proxy logs or a CMDB.
- **`scan`** reads only the host list. It can run on the same computer or
  another one, such as a lab box or a network without TLS inspection (which
  also avoids *Inspected* results). From outside the company network, add
  `-skip-internal`. To test only your own internal apps without touching any
  outside site, add `-internal-only`. The report shows when and on which OS
  each step ran.
- **The one-step run still works** (`./pqc-checker`, or double-click on
  Windows) and also uses the gentle pace by default.

CI runs both steps under `strace` on Linux and fails if `collect` opens a
socket or `scan` opens anything in the home folder.

### Pace

| `-pace` | Sites at once | New connections | Same registrable domain | Probes per site | 300 sites |
|---|---|---|---|---|---|
| `low` | 1 | ≤ 1/s | one at a time, ≥ 2 s apart | only those needed | ~8–10 min |
| **`gentle`** (default) | 4 | ≤ 3/s, ±30% jitter | one at a time, ≥ 1 s apart | only those needed | ~3–4 min |
| `fast` (v0.2 behavior) | 16 | no cap | no limit | all four | ~1 min |

"Same registrable domain" means sites like `login.microsoftonline.com` and
`outlook.office.com` that share an owner domain (eTLD+1) aren't hit in
parallel. "Only those needed" gives the same verdicts as all four probes, with
about 60% fewer connections (see *How sites are tested*). `-concurrency`,
`-rate` and `-full-probes` override single settings. `scan -dry-run` prints an
estimate.

Pacing is about being polite to the network and not looking like a port
sweep. It won't by itself stop an EDR behavior detection; the two-step split
is what separates reading history from connecting out. If your EDR still
flags `collect`, allow it in the EDR console (by hash, or by signing
certificate once releases are signed).

### Common options

| Flag | Default | Meaning |
|---|---|---|
| `-days N` | 30 | lookback window |
| `-top N` | 300 | evaluate the N most-visited hosts (0 = all) |
| `-policy hybrid\|cnsa2` | hybrid | what counts as compliant (`cnsa2` = ML-KEM-1024 only) |
| `-internal-suffix a.com,b.net` | | extra domains to treat as internal |
| `-auto-internal=false` | on | don't treat this computer's DNS search suffixes as internal |
| `-exclude "*.ads.com,tracker.io"` | | hosts to skip |
| `-browsers chrome,edge` | all | limit browsers by family (`chrome`, `edge`, `brave`, `arc`, `vivaldi`, `opera`, `chromium`) or full name (`"edge beta"`) |
| `-proxy auto\|none\|http://h:p` | auto | `auto` = `$HTTPS_PROXY`, then the system proxy (see below) |
| `-json`, `-csv` | off | also write JSON / CSV next to the HTML |
| `-out DIR` | `Documents\PQC Checker Reports` (Windows), `~/PQC Checker Reports` | report folder |
| `-open=false` | | don't open the report |
| `-list-sources` | | show exactly which files would be read, then exit (reads nothing) |
| `-no-probe` | | list hosts only, no network connections |
| `-pace low\|gentle\|fast` | gentle | how fast and how widely to connect (see *Pace*) |
| `-concurrency N`, `-rate R`, `-full-probes` | from `-pace` | override one part of the pace |
| `-timeout D` | 8s | per-handshake timeout |
| `-skip-internal` | | don't test internal sites |
| `-internal-only` | | test only internal sites; never connect to a public address (see below) |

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
  browser-profile files. It accepts only plain files named `History` inside your
  own folders (home, plus your AppData folders on Windows if they are redirected;
  no symlinks, junctions or NTFS streams) and rejects `Cookies`, `Login Data`, `Web Data`,
  `Local State`, `Preferences`, session files and similar. A test plus a
  source-scanning build gate (`internal/safefs/gate_test.go`) fail the build
  if any other code references those files.
- **Read-only copy.** The history file is copied into a private temp folder (0700),
  opened with SQLite `mode=ro&immutable=1`, and deleted as soon as it has been
  read. The browser's own file is never modified. On Windows, if a running
  browser has the file locked, the copy is retried briefly; if it is still
  locked, that profile is reported as "close the browser and run again" (no
  Volume Shadow Copy, which would need admin).
- **Minimal data.** Only URL → hostname, visit count and last-visit time are
  read. Page titles and URL paths are never stored. Reports contain no username,
  computer name or file paths.
- **Handshake only.** For each site it does one to four TLS handshakes (usually
  one or two at the default pace). No HTTP request is sent, there are no
  cookies or credentials, and each connection closes after the handshake.
- **Separable steps.** `collect` never touches the network and `scan` never
  touches browser files (checked with `strace` in CI).
- **No admin, no installer, no telemetry.** Runs as you (`asInvoker` manifest on
  Windows). It writes only to the report folder. Read-only OS lookups: on macOS
  `/usr/sbin/scutil --proxy` and `--dns`; on Windows the user's Internet Options
  (WinHTTP), the DNS suffix search list and the Documents folder location.

## Proxies and internal sites

- **macOS:** system HTTPS proxy and exceptions. A PAC file is detected but not
  evaluated; use `-proxy http://host:port` in PAC-only environments.
- **Windows:** the user's Internet Options. **PAC files and WPAD auto-detection
  are evaluated per site by Windows itself** (WinHTTP), so each site goes
  through the same proxy the browser would use (including `DIRECT`). If the PAC
  can't be loaded, the static proxy and bypass list apply.
- **Linux:** `$HTTPS_PROXY` / `$NO_PROXY`, or `-proxy`.
### Internal vs. external

A site is **internal** if any of these is true, checked in this order:

1. Its name is a private IP address (10/8, 172.16/12, 192.168/16, 100.64/10
   CGNAT as used by Zscaler ZPA and Tailscale, fc00::/7) or a single label
   such as `wiki`.
2. Its name ends in a built-in private suffix: `.corp`, `.local`, `.internal`,
   `.intranet`, `.lan`, `.home.arpa`, `.localdomain`, `.private`.
3. Its name ends in a suffix from `-internal-suffix`, or in one of this
   computer's DNS search suffixes (unless `-auto-internal=false`). A
   `collect` file carries the collecting computer's suffixes, so `scan`
   classifies sites the same way on another machine.
4. Unless `-no-resolve` is given, its name resolves **only** to private
   addresses. This catches split-DNS apps like `jira.acme.com` → `10.1.2.3`. A
   name with any public address is external.

Everything else is external. Rules 1–3 need no network. Rule 4 is one DNS
query per site to your resolver; nothing connects to the site for it.

**Watch out:** a DNS search suffix such as `acme.com` makes *every*
`*.acme.com` site internal by name, including a public website like
`www.acme.com`. In normal scans that only affects the label. With
`-internal-only` such sites aren't contacted (see below), and the console and
report list them so you can tighten `-internal-suffix` or use
`-auto-internal=false`.

### `-internal-only`

Tests only internal sites and never opens a connection to a public address:

- External sites (by rules 1–4) are skipped. They are counted as "not
  contacted" and left out of the results.
- Connections are always **direct**. Through a proxy the tool couldn't see
  where a connection really goes, so `-internal-only` can't be combined with
  `-proxy`, and it ignores the system proxy.
- **Every connection is checked at connect time.** The tool resolves the
  name itself, refuses it if *any* address is public, and then connects to
  the checked IP address. A site that looks internal by name but resolves to
  a public address is therefore never contacted, and a DNS answer can't
  change between the check and the connection.
- DNS: with the default settings, every site in the list is resolved once,
  through your resolver, to find split-DNS internal sites. Add `-no-resolve`
  to test only sites that are internal by name. Those are still resolved
  right before connecting, which is needed to connect at all.
- Works with the one-step run and with `scan`, and `scan -dry-run` shows
  which sites would be tested.

CI checks this with `strace`. An internal-only scan of public IP addresses and
public names, one of them made to look internal with `-internal-suffix`, must
open no connection to a public address. The only other connections allowed
are DNS queries.

## How sites are tested

| Probe | ClientHello offers | Tells you |
|---|---|---|
| A · Browser-like | X25519MLKEM768, X25519, P-256, P-384 (Chrome/Edge key shares) | **Used PQC** + group negotiated |
| B · PQ-only | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | **PQC compliant** |
| C · CNSA 2.0 | SecP384r1MLKEM1024, MLKEM1024 | ML-KEM-1024 support |
| D · Classical | X25519, P-256, P-384 | baseline / reachability |

At `-pace fast` (or with `-full-probes`) every reachable site gets all four.
At `low` and `gentle` only the probes the verdict depends on run:

| Probe A result | Then runs |
|---|---|
| post-quantum group | nothing more: **PQC used** |
| TLS 1.2 or lower | nothing more: **Legacy TLS** |
| classical TLS 1.3 | B, to tell **not preferred** from **classical only** |
| handshake failed | B and D, to tell **breaks with PQC offer** from **unreachable** |
| timeout / refused / not TLS | D |
| DNS or proxy error | nothing more |

C runs only with `-policy cnsa2`. With the default `hybrid` policy the CNSA
column says "not tested". Tests check that every verdict matches the
all-probes result.

Verdicts: **PQC used**, **PQC supported, not preferred**, **Classical only**,
**Legacy TLS (≤ 1.2)**, **Breaks with PQC offer**, **Inspected by proxy**, **Unreachable**,
**Not tested** (`-no-probe`, `-skip-internal`, or an interrupted run).

**TLS inspection.** Each certificate is checked against bundled public roots
(Mozilla) and the operating system's trust store (macOS Keychain, Windows
certificate store including Group Policy/Intune roots, Linux system bundle). If a public site's certificate chains only
to a locally installed CA, an inspection proxy (Zscaler, Palo Alto, Netskope,
etc.) answered instead of the site. That site is marked *Inspected* because
the result describes the proxy, not the site.

**Limitation.** Browsers don't record which key exchange they used, so "Used
PQC" is measured at scan time with a browser-equivalent handshake.

## Build from source

Requires Go 1.27+ (Go 1.26 has the hybrid groups but not `MLKEM1024`).

```bash
go test ./...
./scripts/build.sh 0.2.0                         # all targets into dist/
./scripts/build.sh 0.2.0 windows/amd64           # or just some
```

Windows builds embed a manifest (`asInvoker`, long-path aware), version
information and an icon, generated with `go-winres` from `cmd/pqc-checker/winres/`.

Layout:

```
cmd/pqc-checker/     CLI and orchestration
internal/safefs/     the only opener of browser files (allowlist + build gate)
internal/browsers/   per-OS browser catalog (catalog.go) + profile discovery
internal/platform/   OS facts: user folders, report folder, DNS suffixes, console
internal/history/    History DB → ranked hostnames (no URLs/titles kept)
internal/probe/      TLS probes, ServerHello/HRR wire parser, proxy/CONNECT,
                     Windows WinHTTP PAC/WPAD resolver
internal/trust/      public-vs-OS trust → public / internal-pki / intercepted
internal/classify/   verdicts, compliance policy, priority, hints, internal tagging
internal/scan/       concurrent per-host pipeline (+ integration tests with local TLS servers)
internal/report/     self-contained HTML (no external resources), JSON, CSV
```

Dependencies: `modernc.org/sqlite` (pure-Go SQLite) and
`golang.org/x/crypto/x509roots/fallback` (Mozilla root bundle), plus
`golang.org/x/sys` for the Windows API calls. Everything else is the Go standard library.

## Releases and CI

- **CI** (`.github/workflows/ci.yml`) runs on every push to `main` and on pull requests. It checks gofmt,
  runs vet for every target OS and the tests (including the least-privilege safety gate) with `-race`,
  then govulncheck, then cross-compiles all targets. The suite also runs **natively on Windows and
  macOS runners** (WinHTTP PAC evaluation, Windows file semantics, trust stores, browser paths).
- **Release** (`.github/workflows/release.yml`) runs when a version tag is pushed:

  ```bash
  git tag v0.2.0 && git push origin v0.2.0      # use v0.2.0-rc.1 for a pre-release
  ```

  Each OS is tested and built on its own runner: macOS arm64/amd64/**universal**
  (ad-hoc signed) `.tar.gz`, Windows amd64/arm64 `.zip`, Linux amd64/arm64 `.tar.gz`,
  each with README and LICENSE and smoke-tested. One `SHA256SUMS.txt` covers every
  file, and a GitHub Release is published. You can also
  re-run it for an existing tag from the Actions tab ("Run workflow").
- **Dependabot** checks Go modules and GitHub Actions weekly.
  Before a release, refresh the bundled public root CAs by hand:
  `go get golang.org/x/crypto/x509roots/fallback@latest && go mod tidy`.

## License

MIT. See [LICENSE](LICENSE).
