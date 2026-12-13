# Independent Advisor Notes — `edrscan`

Reviewed at working tree of commit `b83c108` (clean tree). These notes are based
on the actual Go/PowerShell/template/doc files in the folder. The advisor did
not run scans. The published binary's SHA-256 printed in `README.md` matches the
file on disk (`BCCB…AB0C`). Binary provenance was separately verified with
`GOTOOLCHAIN=local go version -m`: Go 1.27.0, `windows/amd64`, `CGO_ENABLED=0`,
`-trimpath=true`.

---

## 1. What this project is

`edrscan` is a single-file Windows command-line tool that answers: *what
security software is actually on this endpoint, is it running, and how current
is the OS patch level?* It is **read-only by design**: it inspects but never
starts, stops, installs, or reconfigures a security product.

Architecture, in plain terms:

- The Go program (`main.go`) provides an interactive numbered menu plus
  non-interactive flags (`-auto`, `-patchcheck`, `-out`, `-json`, `-open`,
  `-version`).
- It embeds a PowerShell 5.1 collector (`scripts/collect.ps1`) and a patch
  collector (`scripts/patchcheck.ps1`) into the exe via `go:embed`
  (`scan.go:16`, `patch.go:17`), writes them to a temp folder, and runs one
  hidden `powershell.exe -ExecutionPolicy Bypass -File …` per operation
  (`scan.go:44-100`). Results come back as JSON.
- Go parses that JSON (`model.go`), correlates evidence from Windows Security
  Center, Defender cmdlets, services, drivers, processes, installed software,
  and hotfixes against a hard-coded vendor database, and assigns a status
  (`Active`, `Running`, `Passive`, `Stopped`, `Disabled`, `Installed`,
  `Unknown`).
- It renders a self-contained Thai HTML report from embedded `html/template`
  files (`templates/report.html.tmpl`, `templates/patch.html.tmpl`) plus a raw
  JSON sidecar, with stable `latest.*` copies.
- Two operating modes: the EDR/Windows scan is **offline** (menus 1–3 /
  `-auto`); the patch check (`-patchcheck`) queries the Windows Update Agent
  for metadata only — no download/install/hide/approve.

Typical users: incident responders and SOC analysts wanting a fast "what do we
actually have on this box?" answer, and sysadmins doing baseline audits —
without an agent install. It is a point-in-time inventory aid, not a
compliance-grade asset management or continuous-monitoring system.

## 2. Strengths

- **The read-only claim is verifiable in code, not just prose.**
  `collect.ps1` and `patchcheck.ps1` contain only
  `Get-CimInstance`/`Get-Process`/`Get-ItemProperty` reads and writes to their
  own `-OutFile`; there is no `Start-Service`, `Stop-Service`,
  `Set-MpPreference`, registry write, or update mutation. The safety contract
  is stated at the top of both scripts and consistently repeated in
  `README.md`, `soal.md`, and the HTML reports.
- **Offline EDR scan.** `collect.ps1` performs no network I/O at all; network
  access is confined to the WUA metadata search in `patchcheck.ps1`
  (documented honestly, including that Windows may start `wuauserv`).
- **Genuinely portable single binary.** PowerShell collectors, both HTML
  templates, and `quickstart.html` are embedded; no external dependencies.
  `findPowerShell()` (`scan.go:27`) and `reportsDir()` fallback to
  `%TEMP%\EDR-Reports` handle common deployment restrictions;
  `console_windows.go`/`console_other.go` handle UTF-8, ANSI, and window
  hiding cleanly.
- **Thoughtful robustness.** Context timeouts (`scan.go:62-79`, 5-min collector
  / 6-min patch check), BOM trimming (`scan.go:96`), filename sanitization
  (`scan.go:155`), Defender CIM fallback when the cmdlet is missing
  (`collect.ps1:92-101`), WSC-unknown-product handling (`model.go:737-783`),
  generic software heuristics (`model.go:785-830`), and a short-pattern guard
  in `matchAny` (`model.go:241-262`) to prevent tokens like "avg" from
  matching arbitrary words.
- **Safe HTML rendering.** Reports use `html/template` (`report.go:687`,
  `patch.go:484`), so host-derived strings (e.g. installed-software names from
  the registry) are escaped automatically.
- **Useful analyst output.** Severity-ranked alerts (`report.go:513-609`),
  explicit status semantics, evidence chips, Defender passive/tamper/exclusion
  handling, pending-reboot detection, and both a polished Thai HTML view and
  machine-readable JSON.
- **Good publication hygiene.** `.gitignore` explicitly excludes `reports/`
  with a clear explanation of the sensitive data inside; the versioned binary
  hash is documented and does match; `soal.md` defines acceptance criteria;
  `ai.md` discloses AI involvement; `build.ps1` runs `go vet ./...` before
  building.

## 3. Risks / limitations

### Accuracy and correctness

- **Detection is heuristic and the vendor DB is unversioned.** Matching is
  substring-based over names/services/drivers/processes (`model.go:568-735`).
  It is good for mainstream products but cannot be authoritative; hidden or
  new products will be missed, and substring collisions are possible. There is
  a concrete typo: the HarfangLab entry matches `harfangleb` in
  `Services`/`Procs` (`model.go:357-358`), so that product would only be found
  via WSC/software name.
- **Non-Defender signature status is effectively always "current".**
  `signatureInfo()` checks `p.SigClass == "warn"` (`model.go:953-958`), but it
  is called at `model.go:699` *before* `SigClass` is set by that same function
  — so the branch is dead. Even when `decodeWSCState` flags outdated
  signatures at `model.go:652-655`, the report will say "current (ตาม
  Security Center)".
- **Collection failures can masquerade as "no products installed".** In
  `collect.ps1`, WSC, services, drivers, processes, software, and hotfix
  queries use `catch { }` with no error recording (lines 158-263), unlike
  Defender which records errors (lines 95, 99). A broken WMI repository or
  permission issue can therefore produce the *critical*
  "ไม่พบผลิตภัณฑ์ความปลอดภัย" alert (`report.go:526-529`) for the wrong reason.
- **Patch numbers are approximate by design, but the UI could be clearer.**
  Missing updates include drivers/feature upgrades (`patchcheck.ps1:134`,
  `patch.go:210-230`); the count uses `max(WUA count, len(updates))`
  (`patch.go:395-398`) while details are capped at 300 (`patchcheck.ps1:140`),
  so category counts can undercount relative to the displayed total.
  `classifyUpdate` also labels any update with a non-empty `MsrcSeverity` as
  "security" by default, which can overstate security exposure. Patch-age
  colour thresholds (45/90 days in `report.go:380-394` and `main.go:334-355`)
  are arbitrary and not tied to actual CVE severity.
- `Win32_QuickFixEngineering.InstalledOn` is often blank or unreliable;
  "latest patch" and its age can be wrong. Windows Server usually lacks
  `root\SecurityCenter2` (documented), and EDR products that hide their
  service/process remain invisible.

### Security and privacy

- **Reports are highly sensitive.** HTML *and* raw JSON include hostname,
  username/domain, hardware manufacturer/model/BIOS, installed software,
  running process names/paths, hotfix `InstalledBy`, Defender exclusion
  counts, and patch state. `.gitignore` protects the repo, but there is no
  built-in redaction/anonymization option, no retention policy, and timestamped
  copies accumulate in `reports/` indefinitely (`latest.*` is overwritten;
  the dated files are not).
- **File-write hardening.** Reports are written with `os.WriteFile(...,
  0o644)` and `latest.html`/`latest.json` writes ignore errors
  (`scan.go:212-214, 226`; `patch.go:564-566, 578`). In a shared writable
  directory, a pre-planted symlink at `latest.html` could redirect a write
  when the tool is run elevated. Low likelihood, but worth closing for a tool
  that is explicitly run as Administrator.
- **Unsigned binary.** `edrscan-v1.0.0.exe` is distributed with a SHA-256
  printed in the same README — not an independent trust anchor. No
  Authenticode signature means SmartScreen, AppLocker, or WDAC may block it,
  and users cannot verify the publisher.
- **EDR visibility of the tool itself.** `powershell.exe -ExecutionPolicy
  Bypass` with a hidden window will generate telemetry in some EDRs
  (acknowledged in `README.md`); in locked-down environments policy may block
  the collector entirely.
- **WSUS claim needs verification.** `patchcheck.ps1:129-131` sets
  `Searcher.Online = $true` while relying on `ServerSelection = 0` (default)
  to honour WSUS policy. Depending on policy, that may still contact Microsoft
  endpoints; worth confirming with a network capture if "WSUS-only" is a hard
  requirement.

### Operational and maintenance

- **No tests and no CI.** There are no `*_test.go` files, no fixtures, no
  GitHub Actions/workflows. `build.ps1` only runs `go vet`. None of the eight
  acceptance criteria in `soal.md` are automatically verified.
- **Toolchain friction.** `go.mod` pins `go 1.27`. The code uses only the
  standard library and features available in much older Go releases; a lower
  minimum (e.g. 1.21+) would make community builds easier.
- **Documentation inconsistencies.** `soal.md` originally said "Generated
  reports and binaries are never committed", while `edrscan-v1.0.0.exe` is
  committed (the exception is explained in `README.md`/`ai.md`; this has now
  been reconciled in `soal.md`). The "AI opinion" block in `README.md` is kept
  intentionally at the owner's request, with links to this file.
- **No `LICENSE` file.** For a public GitHub repository this is a significant
  omission: without it, others have no clear permission to use, copy, or
  redistribute the tool.
- **Versioning artifacts.** `edrscan.exe` and an `edrscan.exe~` backup sit in
  the workspace (ignored). The committed binary is asserted to correspond to
  this source, but there is no reproducible-build recipe, tag, changelog, or
  CI attestation linking a source commit to that exact hash.
- Minor: `Vendor` is set equal to `Name` (`model.go:631`), so the vendor
  column is redundant; `isSecurityUpdate` (`patch.go:232`) and `firstNonEmpty`
  (`main.go:680`) appear to be unused dead code.

## 4. Recommended next steps

### Short-term — before/at publication (highest priority)

1. **Add a `LICENSE`** (e.g. MIT or Apache-2.0) and a `SECURITY.md` with a
   disclosure contact. This is the single biggest blocker for a public
   release.
2. **Fix the two concrete accuracy bugs:** initialize signature class from
   the WSC `defs` byte in `classify()` so non-Defender products can show
   "outdated", and record WMI/CIM failures in `$collectErrors` in
   `collect.ps1`. Also correct the `harfangleb` → `harfanglab` typo.
3. **Add a redaction/anonymization flag** (e.g. `-redact` / `-no-pii`) that
   hashes or suppresses hostname, user/domain, BIOS/model, process paths, and
   software names in both HTML and JSON; sanitize `InstalledBy`. Give reports
   a documented retention/deletion policy.
4. **Publish a signed release.** Code-sign the exe with an Authenticode
   certificate, publish the SHA-256 in a separate signed attestation or GitHub
   Release rather than only in the README, and add a `CHANGELOG.md` + git tag
   `v1.0.0`. Consider attaching the binary to a GitHub Release instead of
   committing it to git; if it stays in git, add a short `REPRODUCIBILITY.md`
   with the exact build command, Go version, and commit.
5. **Reconcile the docs:** align `soal.md` criterion #8 with the binary
   exception (done), and keep review prose in `advice.md` rather than
   duplicating it in `README.md` (the owner chose to keep a short opinion in
   the README as well — maintain a link to this file).

### Medium-term — quality and trust

6. **Add Go unit tests with fixed JSON fixtures** for `classify()`,
   `decodeWSCState()`, `decideStatus()`, `signatureInfo()`,
   `classifyUpdate()/sortedPatchUpdates()`, `latestPatchInfo()`,
   `osDisplayName()`, `parseAnyTime()`, and filename sanitization. Include
   fixtures for: no WSC namespace, Defender passive, WSC signatures outdated,
   multiple AVs, unknown vendor, and a truncated 300-update patch list.
7. **Add CI** (GitHub Actions on Windows): `go vet`, `go test ./...`,
   `go build`, and a smoke test of `-version`. Ideally run the embedded
   collector against synthetic JSON input rather than a live endpoint so CI
   needs no admin rights or network.
8. **Harden file writes:** check errors on the `latest.*` copies, write to a
   temp file then rename, and refuse to follow existing symlinks (or use
   `O_NOFOLLOW` equivalents) for reports written into shared directories.
9. **Make the patch output internally consistent:** either compute category
   counts from the full WUA list or clearly label them as "first 300"; avoid
   classifying a non-security update as "security" purely because it has a
   severity; document the 45/90-day patch-age thresholds as heuristics.
10. **Lower the Go minimum** in `go.mod` to a version contributors actually
    have, and document it in `README.md`.

### Longer-term — scope and ecosystem

11. Add an optional machine-readable, schema-versioned output contract (e.g.
    a `schemaVersion` field and documented JSON schema) so downstream
    automation is stable across releases.
12. Add `-verbose`/`-diagnostics` to surface collector failures explicitly,
    and a `-no-network` assertion that fails the patch check rather than
    silently contacting endpoints when policy forbids it.
13. Consider a data-driven vendor signature file (versioned, with provenance)
    instead of editing `model.go` for each new product, plus a small feedback
    channel for missed products.
14. Decide explicitly whether this remains an IR/baseline aid or grows toward
    compliance inventory; if the latter, it needs historical trending, console
    cross-checks, and authenticated evidence — which would change the
    read-only/offline design materially.

## 5. สรุปภาษาไทย

`edrscan` เป็นเครื่องมือ Windows แบบไฟล์เดียวที่ตอบคำถามว่า "เครื่องนี้มี
EDR/XDR/AV อะไร ทำงานอยู่หรือไม่ และแพตช์เก่แค่ไหน" จุดแข็งคือแนวคิด read-only
ที่ตรวจสอบได้จากโค้ดจริง (สคริปต์ PowerShell มีแต่คำสั่งอ่านค่า ไม่มี
Start/Stop/Set/Install) การสแกน EDR ไม่แตะเครือข่าย การฝังสคริปต์และ template
ไว้ใน exe และรายงานภาษาไทยที่อ่านง่ายพร้อม JSON สำหรับนำไปใช้ต่อ

แต่ควรรับรู้ข้อจำกัดก่อนเผยแพร่: การตรวจจับเป็นการจับคู่ชื่อแบบ heuristic และมี
typo ในฐานข้อมูลผู้ผลิต (`harfangleb`) ฐานข้อมูลลายเซ็นของผลิตภัณฑ์อื่นจะแสดงว่า
"current" เสมอเพราะโค้ดตรวจสถานะก่อนที่ค่าจะถูกเซ็ต และความล้มเหลวในการอ่าน WMI
ถูกกลืนจนดูเหมือน "ไม่พบผลิตภัณฑ์" ตัวเลขแพตช์ที่ขาดรวม driver/feature upgrade
และตัดรายการที่ 300 ทำให้หมวดหมู่ไม่ตรงกับยอดรวม รายงาน HTML/JSON มีข้อมูลระบุ
ตัวตนเครื่องจำนวนมากและยังไม่มีตัวเลือกซ่อนข้อมูล ไฟล์ exe ไม่ได้เซ็นชื่อ และที่
สำคัญที่สุดคือ **ยังไม่มี LICENSE**

สิ่งที่ควรทำก่อนโพสต์สาธารณะตามลำดับ: เพิ่ม LICENSE และ SECURITY.md, แก้บั๊กข้างต้น,
เพิ่มตัวเลือก redact, เซ็นชื่อ release พร้อม tag/CHANGELOG, ทำให้เอกสารไม่ขัดกัน
หลังจากนั้นเพิ่มชุดทดสอบด้วย fixture จริง, CI บน Windows, และจัดการเขียนไฟล์
`latest.*` ให้ปลอดภัยขึ้น โดยรวมแล้วเป็นเครื่องมือที่ดีมากสำหรับงานตอบเหตุการณ์และ
ตรวจสอบ baseline แต่ยังไม่ควรใช้เป็นระบบ inventory ระดับ compliance ครับ
