# ODIN — A DFIR ENDGAME

![ODIN](https://github.com/Worldsleaks/DFIR-Powershell/assets/99112106/4b630b92-febd-4cfa-ba6f-19ffb160e6db)

**Cross-platform incident-response and live-triage collectors**

| Platform | Collector | Current version |
|---|---|---|
| Windows | [`Odin.ps1`](Odin.ps1) | `2.0.0-rc.1` |
| Linux | [`odin-linux`](linux/) (static ELF, Go) | `2.1.0-rc.1` |

## Linux

Download the architecture-specific executable and `SHA256SUMS` from the successful [Linux build workflow](https://github.com/Worldsleaks/DFIR-Powershell/actions/workflows/validate-linux.yml), or build from source. Binaries are generated as CI artifacts rather than checked into Git.

```bash
chmod +x odin-linux-amd64
./odin-linux-amd64 --version
sudo ./odin-linux-amd64 --out /mnt/evidence --case-id IR-1234
```

See the [Linux collector documentation](linux/README.md) for supported distribution families, architecture, acquisition scope, limits, flags and validation. Both collectors use an acquisition-status CSV, per-file SHA-256 manifest and a verified ZIP; Linux additionally records the observed container/namespace scope.

## Windows


ODIN acquires selected Windows endpoint artifacts into a local, case-specific evidence directory. It records individual collection outcomes and seals the output with SHA-256 hashes, then creates and verifies a ZIP for authorized offline analysis.

> Release candidate: validate on a representative Windows endpoint before production deployment. Live collection is not a forensic disk image; it changes system activity and does not guarantee a consistent point-in-time snapshot.

### Requirements

- Windows, preferably a 64-bit elevated PowerShell session.
- Windows PowerShell 5.1 or PowerShell 7.x. Some Windows-specific cmdlets depend on OS edition, architecture, modules and permissions.
- Sufficient free space on an approved evidence destination for both the acquisition directory and ZIP.
- Explicit authorization to collect endpoint and personal information. No external dependencies or automatic uploads.

### Quick start

```powershell
.\Odin.ps1 -OutputPath 'E:\Evidence' -CaseId 'IR-1234'
```

With a smaller collection (no event-log export or archive):

```powershell
.\Odin.ps1 -OutputPath 'E:\Evidence' -CaseId 'IR-1234' -SkipEventLogs -SkipArchive
```

For authorized, current-account browser history snapshots only, add `-IncludeBrowserHistory`.

ODIN remains a standalone script. In a Defender for Endpoint Live Response session, use the authorized script-library and file-retrieval workflow subject to tenant restrictions; verify available cmdlets, execution-account context, output location, archive size and exit status in a lab first. It does not automatically transmit the resulting evidence.

### Artifact coverage

| Collector | Output |
|---|---|
| System and processes | Computer information, process IDs, parent IDs, creation times, command lines, services |
| Network | TCP connections, IPs, interface configuration, DNS cache, firewall rule inventory, SMB shares and current-account mount points |
| Software | Machine/current-account uninstall registry entries; MSI install events from the preceding 30 days |
| Persistence and accounts | Scheduled task configuration, local users, built-in administrator group members (SID-based), RDP sessions |
| Devices | Plug and Play device inventory |
| Windows Event Log | Application, Security, System, and installed Sysmon, Task Scheduler and PowerShell operational channels exported through the Windows event-log service |
| Browser history (opt-in) | Current execution account: Chrome, Edge and Brave default profiles, Opera Stable, Firefox profile history databases |

Event-log export is skipped without elevation or when disabled. Missing modules, missing channels, access errors and empty results are recorded rather than being presented as successfully collected.

The script deliberately does **not** collect browser password databases, cookies, authentication/session material, browser caches, Outlook cache contents or PowerShell user-history contents. Recursive temp-file listing has also been removed from the default scope. These legacy artifacts can expose confidential information or substantially increase acquisition time/size. Any separately authorized collection requires an appropriate acquisition tool and handling process.

### Evidence integrity and interpretation

Each run creates a new, uniquely named directory:

```text
DFIR-HOST-<UTC timestamp>-<unique ID>/
  acquisition.json
  acquisition-status.csv
  Odin.log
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

#### Exit codes

| Code | Meaning |
|---|---|
| 0 | Run finished, with all collector outcomes recorded; check for skipped/unavailable/no-data artifacts |
| 1 | Acquisition setup, manifest, archive or another fatal operation failed |
| 2 | Run finished but one or more collectors failed; partial evidence retained |

### Validation and known limitations

Run the dependency-free synthetic tests without collecting host artifacts:

```powershell
.\tests\Test-Odin.ps1
```

GitHub Actions runs the parser and synthetic tests on Windows PowerShell 5.1 and PowerShell 7. These tests cover unique output paths, artifact outcome states, overwrite protection, retention, hidden files, manifest hashes and archive rejection after tampering. They do not execute or validate all real Windows collectors, MDE or acquire representative evidence from a live endpoint.

- Browser history is a best-effort live database copy, not a transaction-consistent SQLite acquisition. Browsers may hold files open, and non-default Chromium profiles are not collected.
- Local software inventory excludes applications not registered in the queried uninstall keys. Network and task records are selected fields, not complete configuration snapshots.
- Some native event channels and commands require elevation or may be unavailable.
- The script does not image memory, disks, Prefetch or other file-system artifacts. Review status and obtain complementary artifacts using approved tools.

Microsoft documentation: [MSI provider side effects](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/windows-installer-reconfigured-all-applications), [Windows event-log tools](https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log-tools), [Compress-Archive limitations](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.archive/compress-archive).

### Migration from 1.0

This release candidate changes output names and formats. Existing ingestion scripts that expect formatted TXT or the old daily directory name must be updated. No existing evidence is migrated or removed automatically. The CLI remains a single script, with optional parameters.

Maintained by [Worldsleaks](https://github.com/Worldsleaks).
