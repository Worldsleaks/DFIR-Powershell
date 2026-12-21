# ArtifactHog for Windows

**Version:** `2.9.0-rc.1` · PowerShell 5.1 / 7.x

ArtifactHog acquires selected Windows endpoint artifacts into a local, case-specific evidence directory. It records individual collection outcomes and seals the output with SHA-256 hashes, then creates and verifies a ZIP for authorized offline analysis.

> Release candidate: validate on a representative Windows endpoint before production deployment. Live collection is not a forensic disk image; it changes system activity and does not guarantee a consistent point-in-time snapshot.

## Requirements

- Windows, preferably a 64-bit elevated PowerShell session.
- Windows PowerShell 5.1 or PowerShell 7.x. Some Windows-specific cmdlets depend on OS edition, architecture, modules and permissions.
- Sufficient free space on an approved evidence destination for both the acquisition directory and ZIP.
- Explicit authorization to collect endpoint and personal information. No external dependencies or automatic uploads.

## Download and verify

Download the script from [`ArtifactHog.ps1`](ArtifactHog.ps1), or download the **artifacthog-windows** package from a successful [Windows validation workflow](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-windows.yml). The CI package includes a `SHA256SUMS` file. Validate the hash through an approved distribution channel before running the script.

## Quick start

```powershell
.\ArtifactHog.ps1 -OutputPath 'E:\Evidence' -CaseId 'IR-1234'
```

With a smaller collection (no event-log export or archive):

```powershell
.\ArtifactHog.ps1 -OutputPath 'E:\Evidence' -CaseId 'IR-1234' -SkipEventLogs -SkipArchive
```

For authorized, current-account browser history snapshots only, add `-IncludeBrowserHistory`.

ArtifactHog remains a standalone script. In a Defender for Endpoint Live Response session, use the authorized script-library and file-retrieval workflow subject to tenant restrictions; verify available cmdlets, execution-account context, output location, archive size and exit status in a lab first. It does not automatically transmit the resulting evidence.

## Profiles and resource controls

| Profile | Total / per-artifact target | Collection duration | Event-log lookback |
|---|---:|---:|---:|
| Quick | 64 / 16 MiB | 120 s | 12 h (bounded) |
| Standard | 512 / 128 MiB | 600 s | 48 h |
| Deep | 2048 / 512 MiB | 1800 s | 168 h |

Use `-Profile Quick|Standard|Deep`, with optional `-MaxTotalMiB`,
`-MaxArtifactMiB`, `-MaxDurationSeconds`, `-EventLogHours` and
`-CancelFile` overrides. The limits are soft targets checked cooperatively,
not hard resource guarantees; a native call can exceed the targets before
the next check. Creating the operator-controlled cancel file requests
cancellation. `-IncludeCommandLines` and `-IncludeBrowserHistory` are
separate sensitive opt-ins; no profile enables either implicitly.
See the [English user guide](../analyst/USER_GUIDE.md).

## Artifact coverage

| Collector | Output |
|---|---|
| System and processes | Computer information, process IDs, parent IDs, creation times, opt-in command lines, services |
| Network | TCP connections, IPs, interface configuration, DNS cache, firewall rule inventory, SMB shares and current-account mount points |
| Software | Machine/current-account uninstall registry entries; MSI install events from the preceding 30 days |
| Persistence and accounts | Scheduled task configuration, local users, built-in administrator group members (SID-based), RDP sessions |
| Devices | Plug and Play device inventory |
| Windows Event Log | Application, Security, System, and installed Sysmon, Task Scheduler and PowerShell operational channels exported through the Windows event-log service |
| Browser history (opt-in) | Current execution account: Chrome, Edge and Brave default profiles, Opera Stable, Firefox profile history databases |

Event-log export is skipped without elevation or when disabled. Missing modules, missing channels, access errors and empty results are recorded rather than being presented as successfully collected.

The script deliberately does **not** collect browser password databases, cookies, authentication/session material, browser caches, Outlook cache contents or PowerShell user-history contents. Recursive temp-file listing has also been removed from the default scope. These legacy artifacts can expose confidential information or substantially increase acquisition time/size. Any separately authorized collection requires an appropriate acquisition tool and handling process.

## Evidence integrity and interpretation

Each run creates a new, uniquely named directory:

```text
DFIR-HOST-<UTC timestamp>-<unique ID>/
  acquisition.json
  acquisition-status.csv
  ArtifactHog.log
  manifest.sha256.csv
  System Information/
  Connected Devices/
  Event Viewer/
  Browsers/                  (when enabled and found)
DFIR-HOST-<UTC timestamp>-<unique ID>.zip
DFIR-HOST-<UTC timestamp>-<unique ID>.zip.sha256
```

- **acquisition.json**: case ID, execution identity, privileges, time zone, UTC collection interval, script hash and summary.
- **acquisition-status.csv**: per-artifact source, start/end timestamps, status, bytes and error details. `Collected` means an output file was created, not that every possible source was available; `NoData`, `Skipped`, `Unavailable` and `Failed` are distinct outcomes. A partially written failed artifact is retained.
- **manifest.sha256.csv**: path relative to the run directory, length and SHA-256 for each acquired output, including metadata and logs (excluding the manifest itself).
- **ZIP**: contents are checked against the sealed manifest before the final filename is published; its own SHA-256 is written alongside it.
- Original run directories are retained. Earlier acquisitions are never cleared; compression failures do not delete data. A failed operation may leave a `.partial` archive. Do not treat it as verified.

Check the ZIP hash against the sidecar after transport, using PowerShell:

```powershell
Get-FileHash -LiteralPath 'E:\Evidence\<run>.zip' -Algorithm SHA256
Get-Content -LiteralPath 'E:\Evidence\<run>.zip.sha256'
```

The hashes are integrity checks, not digital signatures or proof of chain of custody. Record the acquisition operator, timestamp, case, transport and hash externally; restrict access to evidence and store it on a protected destination. ZIP compression does not encrypt the contents.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Run finished, with all collector outcomes recorded; check for skipped/unavailable/no-data artifacts |
| 1 | Acquisition setup, manifest, archive or another fatal operation failed |
| 2 | Run finished but one or more collectors failed; partial evidence retained |

Evidence sealing rejects reparse points (including junctions and symlinks) in the acquisition directory and checks file size/last-write time around hashing. Use a protected, trusted destination; the live collector is not race-proof against a hostile concurrent writer. CSV/logs and process/service/task metadata may contain sensitive or formula-like content; read them in a safe analyst environment, not directly in a spreadsheet.

## Validation and known limitations

Run the dependency-free synthetic tests without collecting host artifacts:

```powershell
.\tests\Test-ArtifactHog.ps1
```

GitHub Actions runs the parser and synthetic tests on Windows PowerShell 5.1 and PowerShell 7. These tests cover unique output paths, artifact outcome states, overwrite protection, retention, hidden files, manifest hashes and archive rejection after tampering. They do not execute or validate all real Windows collectors, MDE or acquire representative evidence from a live endpoint.

- Browser history is a best-effort live database copy, not a transaction-consistent SQLite acquisition. Browsers may hold files open, and non-default Chromium profiles are not collected.
- Local software inventory excludes applications not registered in the queried uninstall keys. Network and task records are selected fields, not complete configuration snapshots.
- Some native event channels and commands require elevation or may be unavailable.
- The script does not image memory, disks, Prefetch or other file-system artifacts. Review status and obtain complementary artifacts using approved tools.

Microsoft documentation: [MSI provider side effects](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/windows-installer-reconfigured-all-applications), [Windows event-log tools](https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log-tools), [Compress-Archive limitations](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.archive/compress-archive).

## Migration

The project was previously named ODIN / DFIR-Powershell. The Windows script has moved from the repository root to `windows/ArtifactHog.ps1`, and new runs use `ArtifactHog.log` instead of `Odin.log`. CLI parameter names, artifact coverage and the common evidence formats remain unchanged by the reorganization. Existing evidence is not migrated or removed. Older 1.0 ingestion scripts that expect TXT or the old daily directory name still require adaptation.

Maintained by [Worldsleaks](https://github.com/Worldsleaks).
See [acquisition profiles and resource controls](../profiles/README.md). Process command lines now require explicit opt-in.

### Timestamp hotfix
Process CreationDate and TCP CreationTime are exported as invariant UTC ISO 8601 when native values have a reliable time interpretation. Ambiguous DST overlaps, invalid wall times and non-DateTime strings are left blank rather than guessed. Older evidence remains unchanged; the analyst uses observation time when an original timestamp is missing.

## Collection-only workflow

Use `-ArtifactsOnly` (alias of `-SkipArchive`). The sealed directory always retains original artifacts separately and an `artifact-catalog.json` with SHA-256, byte count, format, outcome and required privacy review. See [individual artifact guide](../analyst/ARTIFACT_GUIDE.md). No desktop or API connection is required.


### Enterprise acquisition extensions (suite 3.17)

Quick attempts Security, System, Defender, Sysmon and PowerShell channels, within
the configured recent window; Standard/Deep additionally attempt installed WMI,
Terminal Services, WinRM, Code Integrity, BITS, firewall, SMB and AppLocker
channels. Access is attempted per channel and failures are recorded. Windows
also records UDP endpoints, routing and neighbour tables, SMB sessions, firewall
address/port filters, startup and WMI subscription metadata, drivers and selected
Prefetch file metadata. Prefetch contents, Amcache, SRUM and filesystem journal
parsing are not implemented. Windows byte controls remain soft between collectors.


## Enterprise incident workflow (3.19)

See the [Enterprise operator guide](../analyst/ENTERPRISE_GUIDE.md) for additive incident profiles, verified multihost AI export, limits, and native validation scope.


See the [Deep Forensics and AI Review guide](../analyst/DEEP_FORENSICS_GUIDE.md) for the new native readers, extended collection and verified handoffs.

Use `-IncludeNativeExecutionFiles` only with explicit authorization for bounded Amcache/SRUDB live copies and the selected Shimcache value. See [Advanced Forensics](../analyst/ADVANCED_FORENSICS_GUIDE.md).

## Evidence quality and additional metadata

See the [3.31 operator guide](../analyst/EVIDENCE_QUALITY_GUIDE.md) for collection/analysis separation, sealed collection summary, additional metadata and limits.

## Adaptive IR presets

New additive profiles: lateral-movement, data-exfiltration, insider-threat. Sensitive collection remains explicitly opt-in. See the [Adaptive IR guide](../analyst/ADAPTIVE_IR_GUIDE.md); the planner runs independently on the analyst workstation.
