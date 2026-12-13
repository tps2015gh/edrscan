# AI Usage Disclosure — `edrscan`

This file records how AI assistance was used in the `edrscan` project so that
contributors and reviewers can distinguish AI-generated material from the
original work.

## Summary

An AI coding assistant (OpenCode agent) was used to **prepare the GitHub
repository and draft documentation**. The scanner's Go source code and
PowerShell/HTML assets were already present in the project folder and were
reviewed, not rewritten.

## What AI was used for

- **Repository preparation** — initialized the Git repository and staged the
  source files while keeping generated artifacts out of version control.
- **Documentation** — authored/updated:
  - `README.md` (English overview added to the existing Thai documentation),
  - `soal.md` (problem statement derived from the README and source),
  - `ai.md` (this disclosure).
- **Data-hygiene review** — scanned the project for credentials, secrets, and
  personally/host-identifying information, and added `.gitignore` rules that
  exclude generated scan reports (real hostname, user, hardware, installed
  software and patch data) and compiled binaries.
- **Verification** — reviewed the staged file set a second time via an
  independent agent before the repository is published, and the same checks
  are intended to be repeated before and after pushing to GitHub.

## What AI was NOT used for

- The AI did not author the core scanner logic in `main.go`, `model.go`,
  `scan.go`, `report.go`, `patch.go`, the PowerShell collectors, or the HTML
  templates. Those files were supplied unchanged.
- No endpoint scans were run and no Windows settings or services were changed
  by the AI.
- No GitHub credentials, tokens, or keys were given to the AI. The repository
  has not been published by the AI; publishing requires the project owner to
  supply access credentials and authorize the push.
- No generated report from `reports/` was copied into the repository content.
- A versioned release binary (`edrscan-v1.0.0.exe`) was included at the owner's
  request. It was checked before inclusion: `go version -m` reports Go 1.27.0,
  `windows/amd64`, `CGO_ENABLED=0`, `-trimpath=true`; a string scan found no
  hostnames, user paths, hardware identifiers, or credentials. Unversioned
  `edrscan.exe` and the `edrscan.exe~` backup remain ignored.

## Human oversight

- The project owner reviewed the documentation and the staged file list.
- Publishing is performed only after the owner provides access and confirms
  the pre-push sensitive-data check.
- Post-push verification (remote contents vs. local intended contents) is to be
  performed with the same hygiene checklist.

## Tooling note

- Assistant: OpenCode agent (`hy4-flash`).
- Checks performed with `git` and local text scanning; GitHub CLI (`gh`) was
  not available in the environment, so publishing is expected to use `git`
  with owner-supplied credentials.

## Disclaimer

This disclosure is provided for transparency. The AI output was reviewed by
the project owner, who remains responsible for the final contents of the
repository and for deciding what is safe to publish.
