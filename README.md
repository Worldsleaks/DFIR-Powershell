# ArtifactHog

![ArtifactHog — Cross-platform DFIR](assets/artifacthog-banner.png)

**Cross-platform DFIR · Live evidence acquisition for Incident Response**

[![Windows CI](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-windows.yml/badge.svg)](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-windows.yml)
[![Verifier CI](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-verify.yml/badge.svg)](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-verify.yml)
[![Linux CI](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-linux.yml/badge.svg)](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-linux.yml)

*Dig deeper. Preserve evidence.*

ArtifactHog is an independent, cross-platform collection toolkit for digital forensics and incident response. It acquires selected live system artifacts from authorized endpoints, records the outcome of each collector, and packages evidence for offline analysis with SHA-256 integrity verification.

Windows and Linux are first-class, independently maintained collectors. Select the appropriate platform; neither requires the other.

## Releases

The suite release-candidate pipeline prepares permanent downloadable packages after all collector and verifier validations, with SHA-256 checksums, a scoped CycloneDX SBOM and GitHub build provenance. See [release instructions](RELEASING.md) and [GitHub Releases](https://github.com/Worldsleaks/ArtifactHog/releases) for published candidates; CI packages remain available independently. A passing build is not enterprise certification.

## Acquisition profiles

Both collectors provide [Quick, Standard and Deep profiles](profiles/README.md) with explicit limits and cooperative cancellation. Windows byte targets are soft, unlike Linux streaming limits.

## Choose a collector

| | Windows | Linux |
|---|---|---|
| **Collector** | [ArtifactHog.ps1](windows/ArtifactHog.ps1) | [ArtifactHog Linux](linux/) |
| **Current version** | `2.4.0-rc.1` | `2.4.0-rc.1` |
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

[ArtifactHog Verify](verify/README.md) (currently 2.2.0-rc.2) is a read-only offline CLI for Linux, Windows and macOS analyst workstations. Download the `artifacthog-verify-binaries` package from a successful verifier CI run. It validates the full sealed file manifest, rejects unexpected/nonregular files and unsafe ZIP paths, and compares an externally recorded SHA-256 if provided. Verification never extracts an archive and is not proof of authenticity or acquisition completeness.

```bash
./artifacthog-verify-linux-amd64 --json /mnt/evidence/DFIR-example.zip
```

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
│   └── validate-verify.yml
└── README.md
```

## Validation

- **Windows:** parser and synthetic evidence-integrity tests on Windows PowerShell 5.1 and PowerShell 7.
- **Linux:** unit tests, static analysis, four static architecture builds and unprivileged amd64 container smoke tests on Debian, Ubuntu, Alpine, Rocky Linux, Amazon Linux and openSUSE.
- **Scope:** CI does not certify complete acquisition on real enterprise machines. Full systemd, MDE Live Response, legacy kernel, hardened environment and native non-amd64 testing remain pending.

## Migration from ODIN

ArtifactHog was previously named ODIN / DFIR-Powershell. This reorganization places both collectors at the same level. The old root `Odin.ps1` path has moved to `windows/ArtifactHog.ps1`; Linux executable names and new acquisition log filenames have changed. The existing collector versions, CLI options and evidence manifest/status contract are retained. Update automation that references the prior paths or `Odin.log`. Existing evidence is not changed.

## Maintainer

[Worldsleaks](https://github.com/Worldsleaks) · Digital Forensics & Incident Response

Use only on systems for which you have explicit acquisition authorization.
