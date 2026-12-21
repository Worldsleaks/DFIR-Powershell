# ArtifactHog

![ArtifactHog — Cross-platform DFIR](assets/artifacthog-banner.png)

**Cross-platform DFIR · Evidence acquisition, verification, offline forensic analysis and AI-ready evidence**

[![Windows CI](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-windows.yml/badge.svg)](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-windows.yml)
[![Verifier CI](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-verify.yml/badge.svg)](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-verify.yml)
[![Analyst CI](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-analyst.yml/badge.svg)](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-analyst.yml)
[![Linux CI](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-linux.yml/badge.svg)](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-linux.yml)

*Dig deeper. Preserve evidence.*

ArtifactHog is an independent, cross-platform collection toolkit for digital forensics and incident response. It acquires selected live system artifacts from authorized endpoints, records the outcome of each collector, and packages evidence for offline analysis with SHA-256 integrity verification. The independent analyst engine normalizes selected artifacts, generates evidence-linked reports and provides a strictly local, read-only MCP interface.

Windows and Linux are first-class, independently maintained collectors. Select the appropriate platform; neither requires the other.

## Releases

**3.35.0 stable — Forensic Governance.** Signed custody checkpoints, independent role-bound trust, two-party transfer, restricted minimized AI share with separate private provenance and exact source citation resolution. [Governance operator guide](analyst/GOVERNANCE_GUIDE.md). All 22 validation and publication jobs passed, with 21 uploaded assets.

**3.34.0 — previous stable — Advanced ChronoForge Integration.** Verified acquisition and chunk lineage, occurrence-only ChronoForge import, standalone contextual records, and exact citation round trip. [ChronoForge operator guide](analyst/CHRONOFORGE_GUIDE.md). All 22 validation and publication jobs passed, with 21 uploaded assets.

**3.33.0 — previous stable — Multi-Host Forensic Investigation.** Verified enterprise bundle lineage, per-acquisition adaptive review, clock-separated event references and conservative peer IP/content-hash candidates. All 22 release validation and publication jobs passed, with 21 uploaded assets. [Multi-host guide](analyst/MULTIHOST_GUIDE.md).

**3.32.0 — previous stable Adaptive Incident Response.** Offline, hash-verified scenario-based follow-up planning, review-only recommendations, bilingual outputs, additional collector presets and GUI/CLI access. All 22 release validation and publication jobs passed, with 21 uploaded assets. [Adaptive IR guide](analyst/ADAPTIVE_IR_GUIDE.md).

**3.31.0 — previous stable Evidence Quality & AI Intelligence (integrated 3.27.1–3.31.0).** Sealed collection summaries, conservative source-family gap matrix, separate observation clocks, per-chunk temporal index and bilingual AI prompts; bounded additional Windows/Linux metadata and native Shell Link header reader. See the [Evidence Quality operator guide](analyst/EVIDENCE_QUALITY_GUIDE.md). All 22 release validation and publication jobs passed, including native Windows/Linux standalone campaigns and six Linux distribution families. The release includes 21 uploaded assets. See the guide for format and production validation limits.

**3.27.0 — previous stable Advanced Forensics and Evidence Corroboration (integrated 3.23.1–3.27.0).** Explicit contextual source clocks; bounded Amcache/Win10 Shimcache native decoding; Windows-host ESENT SRUM and MAM XPRESS readers; opt-in native collection, enterprise Linux metadata/application logs, reproducible corpus and typed additional-evidence review. [Advanced operator guide](analyst/ADVANCED_FORENSICS_GUIDE.md). All 22 release validation and publication jobs passed, including synthetic native Windows ESENT/XPRESS tests and frozen Windows/Linux registry/corroboration campaigns. Native format scope and production validation limitations are documented.

**3.23.0 — previous Deep Forensics release — Deep Forensics and evidence-bound AI review (integrated 3.19.1–3.23.0).** All 22 release validation and publication jobs passed, including the pinned ChronoForge import test and native frozen Windows/Linux campaigns. Limited extracted Windows Prefetch/MFT/USN decoding, opt-in Prefetch acquisition, deeper Linux process/audit/web metadata, verified ChronoForge handoff and exact AI citation validation. [Deep Forensics operator guide](analyst/DEEP_FORENSICS_GUIDE.md). Native registry/ESE and production environment validation remain separate.

**3.19.0 — Enterprise Incident Response (previous release).** All 22 release validation and publication jobs passed, including both native frozen multi-host AI bundle campaigns, Linux smoke tests across six distribution families and package verification. Incident-specific profiles, bounded filesystem metadata, a verified multihost AI bundle, offline SIEM query plans and expanded read-only MCP. [Enterprise operator guide](analyst/ENTERPRISE_GUIDE.md). Production endpoint and tenant validation remain separate.

**3.18.0 — forensic reliability, expanded collection and AI-ready evidence (previous release).** All 22 release validation and publication jobs passed. The native campaigns include the frozen AI export, synthetic privacy checks and derivative checksums. Enterprise endpoint and tenant validation remain separate.

- 3.16.3: verified streaming for larger artifacts, fair source quotas, explicit
  unavailable outcomes and recent logs in Quick.
- 3.17.0: structured Linux journal, bounded rotations, CPU sampling; expanded
  Windows EVTX, UDP, network and persistence inventories.
- 3.18.0: headless, offline, independently usable JSONL derivatives with
  per-record provenance, coverage, configurable chunks and privacy controls.

See the [AI-ready export guide](analyst/AI_READY_GUIDE.md) for ChatGPT, Antigravity
or other approved AI workflows. No automatic transfer or external AI dependency.

[![Stable release](https://img.shields.io/github/v/release/Worldsleaks/ArtifactHog)](https://github.com/Worldsleaks/ArtifactHog/releases/latest)
[![Native desktop CI](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-desktop.yml/badge.svg)](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-desktop.yml)

**[3.35.0 stable](https://github.com/Worldsleaks/ArtifactHog/releases/tag/v3.35.0)** separates endpoint collection, headless AI-ready export and optional desktop investigation. The release completed all 22 validation and publication jobs. See [GitHub Releases](https://github.com/Worldsleaks/ArtifactHog/releases/latest). Stable suite status is not enterprise certification. Collector and verifier component versions remain independently tracked.

| Standalone desktop download | Requirements |
|---|---|
| [Windows x64 desktop](https://github.com/Worldsleaks/ArtifactHog/releases/download/v3.35.0/artifacthog-desktop-windows-amd64.exe) | Graphical session for UI; headless AI export supported; separate trusted Verify executable |
| [Linux x64 desktop](https://github.com/Worldsleaks/ArtifactHog/releases/download/v3.35.0/artifacthog-desktop-linux-amd64) | Ubuntu 22.04 build baseline (glibc >= 2.35), graphical session, separate trusted Verify executable |

No installed Python/Tk required for standalone desktop builds. On Linux, set executable permissions after verification. See [release instructions](RELEASING.md), [forensic validation campaign](analyst/VALIDATION.md), [Windows validation record](https://github.com/Worldsleaks/ArtifactHog/releases/download/v3.35.0/validation-windows-amd64.json) and [Linux validation record](https://github.com/Worldsleaks/ArtifactHog/releases/download/v3.35.0/validation-linux-amd64.json).

## Choose your workflow

| Collection only (endpoint) | Optional Analyst desktop (workstation) |
|---|---|
| [Windows collector (PowerShell 5.1/7)](https://github.com/Worldsleaks/ArtifactHog/releases/download/v3.35.0/ArtifactHog.ps1); [Linux x64 collector](https://github.com/Worldsleaks/ArtifactHog/releases/download/v3.35.0/artifacthog-linux-amd64), additional CPU architectures in Releases | Windows x64 or Linux x64 standalone graphical application |
| No desktop, Python, sign-in or network service required | Open one verified extraction, or build a local multi-host investigation |
| `-ArtifactsOnly` / `--artifacts-only` produces a sealed individual-file directory without ZIP | Artifact browser, per-file review copy + provenance, findings, timeline, correlation, bilingual reports |
| SHA-256 catalog, acquisition outcomes, sealed collection summary, JSON/JSONL/CSV/text and native formats | Separate trusted Verify executable required for verified imports |

[Collection-only and individual artifact/AI handoff guide](analyst/ARTIFACT_GUIDE.md). Raw artifacts always require explicit review and approved sharing; no automatic AI transfer or anonymization.

**Enterprise without the GUI:** collect independent sealed acquisitions, then use the new Analyst CLI `enterprise bundle` with an operator-approved manifest and independently recorded digests. The same workflow is available in the desktop Reports tab. [Enterprise guide](analyst/ENTERPRISE_GUIDE.md).

**AI-ready without the GUI:** use the Analyst CLI `ai-export` to generate categorized JSONL chunks, collection coverage, source and derivative hashes, and bilingual AI guidance. See the [AI-ready guide](analyst/AI_READY_GUIDE.md). Default pseudonyms are not anonymization.

## 3.16.2 — Independent collection and analyst workspace

- Catalog individual original files on both platforms, with SHA-256, format, size, outcome and review requirement.
- New navigation, investigation dashboard and independent artifact browser; verified local single-artifact copies with provenance.
- Stream external Linux replay in bounded chunks (64 MiB per file, 256 MiB total); account for oversized physical lines.
- Expand systemd/transient and container persistence configuration metadata; add candidate rule for exact known mining-tool process names.
- Synthetic isolated Linux distribution tests and native GUI/CLI campaigns; real production endpoint validation still requires authorization and suitable hosts.

## 3.16.1 — Linux log replay and reliability

- Structured, provenance-linked SSH success/failure, sudo root and PAM password-change observations, including legacy clocks without invented UTC.
- Four additional candidate rules: resolved SSH failure bursts, root sudo temporary executable paths, memfd executables, and resolved password-change bursts. Review findings against authorized administration.
- External plain-text replay for one host at a time, with local content hashes, explicit unverified input and bounded coverage. No original evidence upload, arbitrary command execution or malware verdict.
- Prioritize volatile snapshots before historical logs, process bounded log lines, and prune expired cross-host observations before candidate-pair budget checks.
- [Linux replay and enterprise validation guide](analyst/LINUX_REPLAY_GUIDE.md). Public tests are synthetic; use local protected copies for organization-specific validation.

## 3.15 — Microsoft Sentinel and Defender XDR

- Bounded read-only KQL pivots using official Azure Monitor Logs workspace and Microsoft Graph Security advanced hunting APIs.
- Sentinel CommonSecurityLog and SigninLogs IP searches; Defender DeviceNetworkEvents IP and DeviceFileEvents/DeviceProcessEvents SHA-256 searches.
- Explicit authorization/indicator approval, fixed tables, UTC window and row caps, response SHA-256 and exact result revalidation. No raw evidence transfer, arbitrary KQL or automated response actions.
- [Microsoft integration guide](analyst/MICROSOFT_GUIDE.md). Mocked API contracts only; live tenant validation remains pending.

## User documentation

Start with the [English operator and analyst user guide](analyst/USER_GUIDE.md):
acquisition profiles, independent verification, reporting, advanced offline
analysis, SOC integrations, MCP, troubleshooting and enterprise lab validation.
See also the [multi-host case management and reporting guide](analyst/CASE_GUIDE.md) and [desktop and bilingual reporting guide](analyst/GUI_GUIDE.md).

## Desktop workspace and bilingual reports (3.14)

- **3.14:** optional local Python/Tk desktop for verified SQLite case creation
  and ingestion, paginated timeline search, finding reviews, local IOC
  registration, cross-host correlation and report generation.
- **English and Spanish reports:** use `--language en|es|both` for the
  individual-acquisition and case-level report CLIs; the desktop defaults
  to both. Bilingual outputs preserve canonical source fields and contain
  separate language inventories and a final root checksum inventory.
- No new Python package dependency, network listener or MCP write capability.

```bash
cd analyst
python -m artifacthog_analysis.gui
python -m artifacthog_analysis.casework report --db /analysis/IR-001.sqlite --language both --output /analysis/IR-001-bilingual
```

See the [desktop and bilingual reporting guide](analyst/GUI_GUIDE.md).
Tk is optional; headless systems can use the existing CLI.
Native automated graphical campaigns run on Windows and Linux; manual
workstation validation remains pending.

## 3.16.0-rc.1 — local case investigations

| Milestone | Implemented capability |
|---|---|
| 3.10 | Local SQLite case database: atomic verified imports, duplicate manifest rejection, event search, local indicator registry and analyst review history |
| 3.12 | Candidate exact shared-IP links across distinct operator-confirmed host labels in bounded UTC windows; explicit roles/time bases; matching registered persistence file hashes |
| 3.13 | Eleven versioned local persistence/anomaly candidate rules for Windows and Linux; source references and coverage |
| 3.16 | Complementary executive and technical offline HTML, structured JSON and CSV reports, analyst dispositions, recommended next steps and final SHA-256 inventory |

```bash
python -m artifacthog_analysis.casework init --db /analysis/IR-001.sqlite --case-id IR-001
python -m artifacthog_analysis.casework add --db /analysis/IR-001.sqlite --host-id endpoint-a --evidence /evidence/case.zip --verifier /trusted/verify --sha256 EXPECTED_SHA256
python -m artifacthog_analysis.casework report --db /analysis/IR-001.sqlite --output /analysis/IR-001-report
```

Run from the analyst distribution. The database is a sensitive local derived
index, not original evidence; host labels are analyst assigned, not
authenticated identities. Candidate findings and shared indicators require
review, not automatic incident attribution. See [case workflow and
limitations](analyst/CASE_GUIDE.md). Milestones 3.14 and 3.15 are delivered in 3.16.0. Collector and verifier versions remain unchanged.

## 3.11.0-rc.2 — forensic reliability hotfix

- Fail closed on unsafe evidence members; use descriptor-relative no-follow reads where supported.
- Reject malformed Windows CSV records and Linux JSONL numeric values or duplicate keys; isolate parsing by acquisition platform.
- Distinguish partial collection from parser limitations across reports, exports, comparisons and MCP; analysis exit code 2 discloses limitations.
- Evaluate missing Sigma fields as unknown, including negative conditions; report per-rule evaluation counts.
- Detect incomplete HTTP responses, invalid SecOps success payloads, and unavailable GTI reputation. Preserve offline MISP export hashes.

## 3.11.0-rc.1 — threat intelligence and SOC pivots

| Milestone | Implemented capability |
|---|---|
| 3.8 | Authenticated read-only MISP attribute search for manually approved IP, domain and SHA-256 indicators |
| 3.9 | Expanded offline Sigma conditions/modifiers, rule SHA-256 and rule-declared MITRE ATT&CK technique/tactic summaries |
| 3.11 | Google SecOps regional Chronicle v1 UDM IP pivots; VirusTotal/Google Threat Intelligence API v3 reputation and optional Mandiant-curated context |

The analyst first creates a **local indicator plan**, then an operator can approve up to ten indicators for selected authenticated, bounded lookups. A separate opt-in CLI does not upload evidence or execute remote changes. GTI/VT lookups may populate shared provider datasets: only non-sensitive, approved indicators are eligible, with a specific acknowledgement. The [integration guide](analyst/README.md#authenticated-integrations-38-and-311) covers setup, commands, privacy and limitations. No live tenant validation has been performed; CI uses mocked API responses.

## 3.7.0-rc.1 — advanced offline DFIR

| Milestone | Implemented capability |
|---|---|
| 3.1 | Native EVTX decoding, bounded records and allowlisted event fields |
| 3.2 | Opt-in Linux socket inode/PID/start-tick correlation in the observed network namespace |
| 3.3 | Offline restricted Sigma evaluator; unsupported rules explicitly reported |
| 3.4 | Exact IP enrichment from local MISP JSON exports |
| 3.5 | Independently verified, analyst-confirmed same-host acquisition comparison |
| 3.6 | Native age X25519 ZIP encryption and detached Ed25519 manifest signatures |
| 3.7 | Timesketch CSV/JSONL and Elastic ECS-compatible NDJSON subset, with provenance and checksums |

See [advanced workflows](analyst/README.md#advanced-workflows-37) for installation, commands, supported subsets and limitations. The original analysis commands remain offline; authenticated integrations are separate and strictly opt-in.

## Previous reliability improvements (3.0.0-rc.2)

- Fail-closed analysis on reread integrity errors; status CSV validation against v1 metadata and manifest.
- Invariant Windows UTC timestamps, architecture-aware Linux socket decoding, and improved temporal PID checks.
- MCP session-bound case identity and bounded pagination; no new write or execution permissions.
- Report SHA-256 inventory, restrictive POSIX output permissions and parser coverage.
- CI dependencies pinned to official Node.js 24 action commits and tracked by Dependabot.

## Acquisition profiles

Both collectors provide [Quick, Standard and Deep profiles](profiles/README.md) with explicit limits and cooperative cancellation. Windows byte targets are soft, unlike Linux streaming limits.

## Choose a collector

| | Windows | Linux |
|---|---|---|
| **Collector** | [ArtifactHog.ps1](windows/ArtifactHog.ps1) | [ArtifactHog Linux](linux/) |
| **Current version** | `2.9.0-rc.1` | `2.10.0-rc.1` |
| **Runtime** | Windows PowerShell 5.1 / PowerShell 7.x | Static Go ELF; no runtime installation |
| **Distribution** | [Windows script and checksum](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-windows.yml) | [Linux binaries and checksums](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-linux.yml) |
| **Documentation** | [Windows guide](windows/README.md) | [Linux guide](linux/README.md) |

> Both collectors remain release candidates. Validate on a representative, authorized endpoint before operational deployment. Live collection is not a forensic disk or memory image.

## Quick start

### Windows

Download the script from the Windows guide or the **artifacthog-windows** CI package. Run in an authorized PowerShell session with an approved evidence destination:

```powershell
.\ArtifactHog.ps1 -OutputPath 'E:\Evidence' -CaseId 'IR-2026-001'
```

See the [Windows guide](windows/README.md) for elevation, browser-history options, native EVTX exports, MDE Live Response considerations and limitations.

### Linux

Download **artifacthog-linux-binaries** from a successful Linux CI run. Choose the executable for your CPU architecture and verify the included checksums before running it.

```bash
sha256sum -c SHA256SUMS
chmod +x artifacthog-linux-amd64
sudo ./artifacthog-linux-amd64 --out /mnt/evidence --case-id IR-2026-001
```

| Architecture | Executable |
|---|---|
| x86-64 | `artifacthog-linux-amd64` |
| ARM64 | `artifacthog-linux-arm64` |
| IBM Power (little-endian) | `artifacthog-linux-ppc64le` |
| IBM Z | `artifacthog-linux-s390x` |

The [Linux guide](linux/README.md) covers distribution support, container scope, resource limits, build instructions and operational caveats. CI packages are downloadable build artifacts (not permanent releases) and expire after 90 days.

## Verify evidence independently

[ArtifactHog Verify](verify/README.md) (currently 2.2.0-rc.4) is a read-only offline CLI for Linux, Windows and macOS analyst workstations. Download the `artifacthog-verify-binaries` package from a successful verifier CI run. It validates the full sealed file manifest and v1 status rows against metadata and sealed sizes, rejects unexpected/nonregular files and unsafe ZIP paths, and compares an externally recorded SHA-256 if provided. Verification never extracts an archive and is not proof of authenticity or acquisition completeness.

```bash
./artifacthog-verify-linux-amd64 --json /mnt/evidence/DFIR-example.zip
```

## Analyze verified evidence

The [ArtifactHog Analyst](analyst/README.md) module (3.35.0) runs on Python 3.11+ on the analyst workstation, independently of collection. Provide the trusted compiled Verify executable and ideally the externally recorded evidence SHA-256.

```bash
cd analyst
python -m artifacthog_analysis.timeline /evidence/case.zip --verifier /trusted/artifacthog-verify --sha256 EXPECTED_SHA256 --output /analysis/timeline.json
python -m artifacthog_analysis.report /evidence/case.zip --verifier /trusted/artifacthog-verify --sha256 EXPECTED_SHA256 --output /analysis/report-001
```

- **Governance:** signed custody attestations and restricted AI disclosure candidates with independent inventories; [operator guide](analyst/GOVERNANCE_GUIDE.md).
- **ChronoForge:** sealed, clock-safe handoff and original evidence citation review; see the [advanced integration guide](analyst/CHRONOFORGE_GUIDE.md).
- **Timeline:** UTC normalization, original or observed timestamp basis, artifact SHA-256 and source record; candidate PID parent/connection links with temporal conflict rejection, and explicit parser coverage.
- **Reports:** offline individual-acquisition HTML/JSON/CSV and case-level executive/technical reports with final SHA-256 inventory; new output directories only.
- **Case management and detection:** transactional local SQLite index, bounded multi-host IP and registered file-hash leads, sixteen persistence/anomaly rules, and analyst dispositions.
- **Threat intelligence and SIEM:** local indicator planning, authenticated MISP, Google SecOps UDM and GTI/VT lookup CLI; expanded Sigma with ATT&CK tags.
- **MCP:** optional official Python SDK; local stdio, explicit consent to model access, fixed authorized case root and verifier, redacted read-only tools with pagination and case-digest binding per session. See the [MCP configuration guide](analyst/README.md#mcp-server-300-candidate). A client may send results to a remote model; obtain approval and use protected offline copies.

The analyst supports selected process, Windows TCP and MSI records, Linux TCP/UDP IPv4/IPv6 socket snapshots, journal and unambiguous classic/audit timestamps. Native EVTX and opt-in same-namespace Linux socket ownership are now supported within documented limits. Browser databases, ambiguous syslog timestamps and exhaustive incident attribution are not decoded. Candidate associations do not establish compromise or attribution. A changed or unreadable sealed artifact stops analysis; parsing limits and malformed records are explicitly disclosed.

## Artifact coverage

| Domain | Windows | Linux |
|---|---|---|
| **Processes and system** | CIM processes and services, system information | Procfs process metadata, kernel, CPU, memory, uptime, mounts |
| **Network** | TCP, interfaces, DNS cache, firewall and SMB shares | TCP/UDP/Unix tables, routes, ARP, interfaces, optional sockets and nftables |
| **Software** | Uninstall registry and MSI events | DPKG, RPM, APK and other supported local package tools |
| **Persistence** | Scheduled tasks and service inventory | systemd, OpenRC, SysV and cron metadata / small-file hashes |
| **Accounts** | Local users, administrator group and RDP sessions | Local user/group metadata and login/session records |
| **Logs** | Native EVTX export of selected channels | Bounded journal, classic authentication/system/audit logs and kernel messages |
| **Platform-specific** | PnP inventory, optional current-account browser history | Namespaces and cgroups, bounded optional process arguments |

Coverage depends on privileges, OS configuration and available native tools. The platform guides describe what is intentionally excluded.

## Shared evidence model

Both implementations produce a unique acquisition directory with a [versioned evidence contract (1.0.0)](schemas/README.md):

```text
DFIR-<host>-<timestamp>-<unique-id>/
  acquisition.json           Case and execution metadata
  acquisition-status.csv     Per-collector outcome, time and error details
  ArtifactHog.log            Acquisition log
  manifest.sha256.csv        File paths, sizes and SHA-256 hashes
  ...                        Platform-specific artifacts
DFIR-<host>-<timestamp>-<unique-id>.zip
DFIR-<host>-<timestamp>-<unique-id>.zip.sha256
```

- **Traceable:** UTC timestamps, case ID, execution context and collector statuses.
- **Non-destructive by design:** unique paths, no automatic deletion of previous acquisitions, original evidence retained on failure.
- **Verifiable:** a manifest for every output file; verified ZIP and separate SHA-256 checksum.
- **Local by default:** no automatic upload or remote access; sensitive user-artifact collection is restricted or requires explicit options.
- **Transparent:** unavailable sources and partial or failed acquisitions are recorded.

Hashes support integrity checks, not signatures or a complete chain of custody. Keep evidence on a protected destination, record its handling externally, and corroborate live results with approved offline tools.

## Project structure

```text
ArtifactHog/
├── analyst/                 # Offline analysis, opt-in SOC integrations and MCP server
├── profiles/                # Shared acquisition policy
├── verify/                  # Independent offline verifier
├── schemas/                 # Versioned evidence contract
├── assets/
│   └── artifacthog-banner.png
├── windows/
│   ├── ArtifactHog.ps1
│   ├── README.md
│   └── tests/
│       └── Test-ArtifactHog.ps1
├── linux/
│   ├── main.go
│   ├── acquisition.go
│   ├── collectors.go
│   ├── integrity.go
│   ├── artifacthog_test.go
│   ├── go.mod
│   ├── README.md
│   └── tests/
│       └── smoke-container.sh
├── .github/workflows/
│   ├── validate-windows.yml
│   ├── validate-linux.yml
│   ├── validate-verify.yml
│   ├── validate-analyst.yml
│   └── release.yml
└── README.md
```

## Validation

- **Windows:** parser and synthetic evidence-integrity tests on Windows PowerShell 5.1 and PowerShell 7.
- **Linux:** unit tests, static analysis, four static architecture builds and unprivileged amd64 collector → independent verifier container integration tests on Debian, Ubuntu, Alpine, Rocky Linux, Amazon Linux and openSUSE.
- **Analyst:** synthetic Windows/Linux evidence, ZIP/directory verification, timeline correlation, report escaping and MCP SDK protocol tests on Windows, Linux and macOS.
- **Scope:** CI does not certify complete acquisition on real enterprise machines. Full systemd, MDE Live Response, legacy kernel, hardened environment and native non-amd64 testing remain pending.

## Migration from ODIN

ArtifactHog was previously named ODIN / DFIR-Powershell. This reorganization places both collectors at the same level. The old root `Odin.ps1` path has moved to `windows/ArtifactHog.ps1`; Linux executable names and new acquisition log filenames have changed. Existing evidence manifest/status contract remains supported; profile defaults and opt-in command-line collection have changed. Review collector guides before upgrading. Update automation that references the prior paths or `Odin.log`. Existing evidence is not changed.

## Maintainer

[Worldsleaks](https://github.com/Worldsleaks) · Digital Forensics & Incident Response

Use only on systems for which you have explicit acquisition authorization.
