# PQC Checker on Windows: tester checklist (v0.2)

Thanks for testing! This takes about 20–30 minutes. You don't need admin rights.
Please send back the **console output** (copy/paste or screenshot) for each step,
and the files listed under "What to send back".

**What the tool does:** it reads only your browser *history* (never cookies or
passwords), makes a TLS handshake to each site you visited (no web pages are
loaded), and writes an HTML report to `Documents\PQC Checker Reports`. Nothing
is uploaded anywhere.

## 0. Setup
1. Unzip `pqc-checker-<version>-windows-amd64.zip` (use `-arm64` on an ARM
   laptop such as a Surface Pro X / Snapdragon PC) to a folder such as `Downloads`.
2. Note your setup: Windows version (Settings → System → About), x64 or ARM,
   corporate-managed or personal, on VPN or not, and which browsers you use.

## 1. Launch and SmartScreen
1. Double-click `pqc-checker.exe`.
   - **Expected:** SmartScreen may show "Windows protected your PC" (the file
     is not code-signed yet). Click **More info → Run anyway**.
   - Note if your antivirus/EDR (Defender, CrowdStrike, SentinelOne, …) blocks
     or quarantines it, and the exact message. *This is important feedback.*
2. **Expected:** a console window shows progress, the report opens in your
   browser, and the window stays open with "Press Enter to close this window."

## 2. Dry run: what will be read
Open **PowerShell** in the folder (Shift+right-click → "Open PowerShell window here"):
```powershell
.\pqc-checker.exe -version
.\pqc-checker.exe -list-sources
```
- **Expected:** every browser profile you use is listed, with a path ending in
  `\History`. Nothing else is listed.
- ❗ Report any browser/profile you use that is **missing**, with its folder
  (e.g. `%LOCALAPPDATA%\…\User Data`).
- Island, Prisma Access Browser and other enterprise browsers should appear
  marked "(auto-detected Chromium-based browser)". If one is missing, run this
  (it only lists file names and sizes; it opens nothing) and send the output:
  ```powershell
  Get-ChildItem $env:LOCALAPPDATA, $env:APPDATA -Recurse -Depth 6 -Filter History -File -ErrorAction SilentlyContinue |
    Select-Object FullName, Length, LastWriteTime
  ```

## 3. Run while your browsers are open
Leave Chrome/Edge **open** and run:
```powershell
.\pqc-checker.exe -json
```
- **Expected:** a ✓ line per profile with a site count. If you see "the history
  file is locked by the running browser", note which browser; then close it,
  run again and note whether it worked.
- Note how long the run took.

## 4. Network and proxy
In the console output, find the line `Testing TLS key exchange (network: …)`.
- **Expected:** it matches your setup:
  - "direct" on a home network without a proxy;
  - "PAC http://… - evaluated per site by Windows" when your company uses a PAC
    file (check Settings → Network & internet → Proxy → "Use setup script");
  - "http://proxy:port (Windows system proxy)" for a manual proxy.
- If your company uses Zscaler, Netskope, Palo Alto or similar, many external
  sites should show **Inspected** in the report. Note the vendor named in the report.
- If the line shows "Treating this computer's DNS suffixes as internal: …",
  check those are your company's internal domains.

## 5. Report review
In the report (also in `Documents\PQC Checker Reports`):
- The header chips show **OS: Windows (x64)** and the network.
- Spot-check 3 sites you know: e.g. `www.google.com` and `www.cloudflare.com`
  should show **PQC used** (X25519MLKEM768) unless inspected by a proxy.
- Look for sites marked **Inspected** that you think are *not* behind your
  company's proxy (possible false positive; Windows trusts some CAs that
  Firefox's list doesn't).
- Note anything confusing in the wording.

## 6. Optional: confirm it reads nothing else (Process Monitor)
If you're comfortable with Sysinternals **Process Monitor**:
1. Filter: *Process Name is pqc-checker.exe* → Include; *Operation is CreateFile* → Include.
2. Run `.\pqc-checker.exe -no-probe -open=false`.
3. **Expected:** under browser folders, only files named `History` are opened
   (plus the copies in `%TEMP%\pqc-checker-*`). No `Cookies`, `Login Data`,
   `Web Data`, `Local State` or `Preferences`.

## What to send back
- Console output from steps 2, 3 and 4.
- The `.json` file from step 3. It contains visited **hostnames** only, so
  review it first, or send just the summary counts if you prefer.
- Antivirus/SmartScreen messages, missing browsers, and anything that looked wrong.
