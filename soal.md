# Soal — Problem Statement

## Background

Endpoint security tooling (EDR / XDR / antivirus) is a core part of a Windows
security baseline, but there is no single built-in Windows screen that answers
all of the following at once:

- Which security products are actually installed and registered?
- Are their services and drivers running, stopped, passive, or disabled?
- Is Microsoft Defender active, passive, or turned off?
- What exact Windows build / UBR is the machine on?
- Which hotfixes (KB) are installed, and which updates are still missing?

Answering this manually means running several WMI/CIM queries, PowerShell
cmdlets, and registry reads, then correlating the results by hand. Inventory
collected this way is also easy to get wrong when a product hides its service
or does not register with Windows Security Center.

## Problem

Build a small, portable command-line tool for Windows that produces a single,
readable inventory report of the endpoint's security posture — covering
security products, Windows version/patch level, and Defender state — without
changing the state of the machine and without requiring an agent install.

A key operational constraint is that the tool must be **safe to run on a
production endpoint**: it must never start, stop, install, or reconfigure any
security sensor, and the EDR inventory scan must work fully offline.

## Objectives

1. Detect installed EDR / XDR / antivirus products and report their real
   status (Active, Running, Passive, Stopped, Disabled, Installed, Unknown).
2. Report the Windows edition, version, build, UBR, and installed hotfixes.
3. Report Microsoft Defender state (real-time protection, tamper protection,
   running mode, signature freshness, scan age).
4. Optionally report the latest installed patch and the number of missing
   updates from Windows Update / WSUS.
5. Export results as a self-contained HTML report plus raw JSON for automation.
6. Do all of the above read-only, with no network calls for the EDR scan.

## Functional requirements

- CLI with an interactive numbered menu plus non-interactive flags:
  `-auto`, `-patchcheck`, `-out`, `-json`, `-open`, `-quickstart`, `-version`.
- Read-only data sources: `root\SecurityCenter2`, WMI classes (`Win32_Service`,
  `Win32_SystemDriver`, `Win32_Process`, `Win32_OperatingSystem`,
  `Win32_QuickFixEngineering`), Defender cmdlets/CIM, `Uninstall` registry keys,
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, and reboot-pending keys.
- Product identification by matching product names, services, drivers,
  processes, and installed software against an internal vendor database
  (Defender/MDE, CrowdStrike, SentinelOne, Cortex XDR, Trend Micro, Sophos,
  Trellix, Symantec, Carbon Black, and many others).
- Single-file HTML report in Thai, with a companion JSON file of raw data.
- Stable `latest.html` / `latest.json` copies for quick access.
- Writable report directory with fallback to `%TEMP%\EDR-Reports\`.
- Clear, non-zero exit status on failure and actionable error messages.

## Constraints / non-goals

- **Read-only by design.** No `Start-Service`/`Stop-Service`, no
  `Set-MpPreference`, no driver load/unload, no DLL injection, no memory reads
  of a sensor, and no registry/file-system changes.
- The EDR inventory scan (menu 1–3 / `-auto`) performs **no network I/O**.
- The patch check (menu 4 / `-patchcheck`) only queries Windows Update Agent
  metadata; it never downloads, installs, hides, or approves updates.
- Windows only; PowerShell 5.1+ (or `pwsh`) is required by the collector.
- Values are a point-in-time snapshot; some products cannot be detected if
  they hide their service/process or do not register with Security Center.
- Windows Server often lacks `root\SecurityCenter2`, so the tool must fall
  back to service/driver/software evidence and say so in the report.

## Deliverables

- Single portable `.exe` (Go, embedded PowerShell collector + HTML templates).
- Source code and build script (`build.ps1`).
- User documentation (`README.md`, `quickstart.html`).
- This problem statement (`soal.md`) and the AI usage disclosure (`ai.md`).
- Generated `reports/` output (local only — excluded from version control
  because it contains real host inventory data).

## Acceptance criteria

| # | Criterion | Pass condition |
|---|---|---|
| 1 | Detection | Known EDR/AV products on the host appear with a plausible status |
| 2 | Accuracy | Windows build/UBR and hotfix list match the host |
| 3 | Defender | RTP/tamper/mode fields are reported or explicitly marked unavailable |
| 4 | Patch check | Latest installed KB and missing-update count are shown (online mode) |
| 5 | Output | HTML + JSON are created with matching host/timestamp names |
| 6 | Safety | No sensor/service/config change and no network I/O during EDR scan |
| 7 | Portability | Runs from any writable folder; falls back to `%TEMP%` if needed |
| 8 | Hygiene | Generated reports and unversioned binaries are never committed; only the official versioned release binary (`edrscan-v*.exe`) is included |
