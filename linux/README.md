# ArtifactHog Linux — live-triage collector

Version: **2.10.0-rc.1** (release candidate)

ArtifactHog Linux is a standalone, locally executed ELF collector for authorized enterprise Linux incident response. It uses Go's standard library and static builds (CGO disabled); no Go runtime, Python, Bash, package installation or agent is needed on the target. Optional native commands provide richer evidence when present.

## Download and verify

1. Open a successful [ArtifactHog Linux validation and binaries](https://github.com/Worldsleaks/ArtifactHog/actions/workflows/validate-linux.yml) run and download the **artifacthog-linux-binaries** artifact. CI artifacts expire; retain a verified copy under your organization's approved software distribution process.
2. Select the suitable binary using 'uname -m':

| uname -m | Binary |
|---|---|
| x86_64 | artifacthog-linux-amd64 |
| aarch64 | artifacthog-linux-arm64 |
| ppc64le | artifacthog-linux-ppc64le |
| s390x | artifacthog-linux-s390x |

3. Verify the SHA256SUMS file via a trusted acquisition/distribution channel and validate the downloaded binaries. Hashes are not signatures.

~~~bash
sha256sum -c SHA256SUMS
chmod +x artifacthog-linux-amd64
./artifacthog-linux-amd64 --version
~~~

Run with explicit authorization and an approved local evidence destination:

~~~bash
sudo ./artifacthog-linux-amd64 --out /mnt/evidence --case-id IR-2026-001
~~~

Running as an ordinary account is supported, but permission-limited data can be absent or partial. ArtifactHog does not elevate itself.

## Enterprise compatibility

Collectors detect the tools and files available at runtime, not an assumed distribution name.

| Family | Package inventory | Services / logs |
|---|---|---|
| Debian and Ubuntu | dpkg-query | systemd when running, SysV metadata, journal, auth.log/syslog |
| RHEL, Rocky, AlmaLinux, Oracle Linux, CentOS, Amazon Linux | rpm | systemd when running, SysV metadata, journal, secure/messages/audit |
| SUSE / openSUSE | rpm | systemd when running, service metadata, journal, zypp history |
| Alpine | apk | OpenRC when available, SysV/cron metadata, classic logs |
| Minimal containers and other distros | procfs, local account files, optional detected package managers | current namespace only; optional commands may be unavailable |

The static binary avoids dependence on the host's glibc/musl version. Go 1.24+ has a documented baseline Linux kernel requirement of 3.2 or newer for supported architectures; architecture-specific and kernel configuration restrictions may apply. This is not a guarantee of compatibility with old unsupported distributions or custom hardened kernels. See [Go Linux requirements](https://go.dev/wiki/Linux).

The Linux CI builds amd64, arm64, ppc64le and s390x and exercises the amd64 binary inside non-privileged, network-isolated Debian, Ubuntu, Alpine, Rocky Linux, Amazon Linux and openSUSE images. Containers share the runner kernel, so this is not equivalent to testing full systemd servers, old distribution kernels, every architecture, or hardened production policy.

## Acquisition coverage

- **Volatile process state:** PID, PPID, process name, state, UID/GID fields, RSS, thread count, executable link and available start ticks relative to boot. Optional raw argument arrays with '--include-command-lines'. No process environment variables or process memory.
- **Network state:** visible /proc socket tables (TCP/UDP/Unix), local routes, ARP and interface counters; optional ss or netstat, ip or ifconfig/route, nft ruleset. Legacy iptables-save is intentionally not invoked because it may load kernel modules.
- **Host and namespace:** kernel version, CPU/logical CPU counters, load, memory, uptime, kernel modules, mount metadata, cgroups, namespace identifiers, PID 1 name and container markers.
- **Accounts:** names, numeric IDs, home/shell and group membership from local files, excluding password fields. Does not enumerate LDAP/NSS remote directories.
- **Software:** installed packages from available dpkg-query, rpm, apk and pacman; no network repository queries.
- **Services and persistence:** systemd running/unit/timer inventory where the runtime is present; OpenRC inventory where available; bounded shallow metadata of systemd, SysV, cron and loader files, small-file SHA-256, symlink targets. Does not execute service scripts or export cron/unit configuration contents.
- **Login and event evidence:** who and bounded last output, bounded journal window and kernel log, bounded tails of known auth, system, cron, package and Linux audit logs. Does not collect log rotations or export raw journal databases. A log tail is a specified acquisition window, not a full log.
- **Intentionally excluded:** password hashes, shadow/gshadow, SSH keys, tokens, browser credential/session data, shell histories, application database contents, credential stores, memory/disk images, arbitrary directories and container runtime sockets.

## Controls and resource limits

| Option | Default | Description |
|---|---:|---|
| --out | . | Parent evidence directory; each run makes a new private child |
| --case-id | empty | Case identifier, metadata only |
| --profile | standard | quick, standard or deep; explicit options override defaults |
| --max-duration | 10m | Collection deadline, excluding sealing |
| --include-socket-owners | false | Opt in to bounded same-namespace socket inode/PID snapshots |
| --skip-archive | false | Preserve sealed directory without ZIP |
| --skip-logs | false | Skip journal, kernel messages and classic log tails; who/last still run |
| --include-command-lines | false | Opt in to process arguments, which may contain secrets |
| --max-artifact-mib | 16 | Cap individual collected output |
| --max-total-mib | 256 | Cap aggregate collector bytes (metadata and ZIP overhead excluded) |
| --log-tail-mib | 4 | Max bytes at the end of each known classic log, clamped to per-artifact limit |
| --timeout | 15s | Timeout per external command, with process group cancellation |
| --log-hours | 48 | Journal lookback in hours |
| --journal-lines | 10000 | Max journal entries |
| --max-processes | 20000 | Max visible process records considered |
| --version | | Print version/architecture |

Profile defaults: quick 64 MiB total / 4 MiB per artifact / 2 minutes
(logs skipped by default); standard 256 / 16 MiB / 10 minutes; deep
1024 / 64 MiB / 30 minutes and a 168-hour journal lookback. No profile
automatically enables sensitive command lines or socket ownership. See the
[English user guide](../analyst/USER_GUIDE.md).

For a smaller live response run:

~~~bash
./artifacthog-linux-amd64 --out /mnt/evidence --case-id IR-001 --skip-logs \
  --max-artifact-mib 4 --max-total-mib 64 --timeout 5s
~~~

Limits are not a guarantee of maximum wall-clock time: direct reads from a hung or adversarial filesystem and disk writes can still block. Log tails may begin mid-record, and records in capped text/JSONL output may end mid-record; inspect acquisition status before parsing. The collector does not install tools, modify configurations, restart services, clear logs, access remote hosts, attempt namespace escapes, or upload evidence. Running a live collector inevitably creates process/I/O activity and may generate audit events or update file access times.

## Evidence format and integrity

The output follows ArtifactHog's shared evidence convention:

~~~text
DFIR-host-<UTC timestamp>-<random>/        (0700)
  ArtifactHog.log                                (0600)
  acquisition.json
  acquisition-status.csv
  manifest.sha256.csv
  system/
  network/
  software/
  services/
  persistence/
  logs/
DFIR-host-<UTC timestamp>-<random>.zip
DFIR-host-<UTC timestamp>-<random>.zip.sha256
~~~

- 'acquisition.json' stores the version, case ID, host, execution UID/effective UID, architecture, kernel, detected distribution, timezone and UTC interval, binary hash, observed namespace scope, configuration and outcome totals.
- 'acquisition-status.csv' uses the shared cross-platform columns (Artifact, Source, Status, StartedUtc, EndedUtc, Bytes, Detail). 'Collected' means the requested output/window was written; 'NoData', 'Skipped', 'Unavailable', 'Partial' and 'Failed' are distinct. Formula-like error detail is escaped for spreadsheet import; the underlying detail also appears in the log.
- 'manifest.sha256.csv' contains the relative path, byte length and SHA-256 of every output file, including metadata and log but excluding itself.
- The ZIP is streamed, checked against the sealed manifest (including its own digest as a separate entry), checked for unexpected or duplicate entries and then published without overwriting existing files. The source directory is retained. A '.partial' archive is not a verified published package.
- Atomic no-clobber publication uses a hard link on the destination filesystem. On an unsupported filesystem use '--skip-archive', preserve the sealed directory and package it with your approved evidence workflow.
- ZIP and manifest hashes detect changes but are not signatures or a complete chain of custody. Record the acquisition operator, scope, timestamp, transport and hash externally; store evidence with access controls and encryption where required.

Exit 0: ended with outcomes recorded (review unavailable/skipped/no-data states).
Exit 1: fatal setup, metadata, manifest, archive or other operation failure; check retained output.
Exit 2: one or more collectors produced partial or failed output; review the status CSV.

## Migration from ODIN

The project was previously named ODIN / DFIR-Powershell. The binary names are now `artifacthog-linux-<architecture>` and new acquisition runs write `ArtifactHog.log`. The CLI flags, collector versions, evidence schema and acquisition scope remain unchanged by the reorganization. Previously created evidence is not migrated or removed.

## Build from source and validate

~~~bash
cd linux
go test -v ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o artifacthog-linux-amd64 .
~~~

Unit tests use synthetic files for status, size caps, secure permissions, overwrite rejection, log tails, exclusion of password fields, symlink/FIFO refusal, manifests, hidden files, ZIP hashes and tampering. CI runs additional container smoke tests without collecting the CI host or uploading the test evidence. For production, validate actual acquisition in representative approved Linux VMs, including restricted accounts, systemd, auditd, container and filesystem configurations. The initial release is not a forensic imaging or validation certification.

On a compromised endpoint the kernel, system tools, logs and metadata may be misleading. Use an externally verified copy of ArtifactHog and approved offline forensic tools for corroboration; do not treat a successful exit as proof of absence of compromise.

See [acquisition profiles and resource controls](../profiles/README.md).


### Socket ownership (opt-in)

Add `--include-socket-owners` to an authorized acquisition to record bounded
PID/socket inode/start tick/network namespace associations, not descriptor
contents or unrelated FD targets. The collector does not enter other namespaces.
Limits: configured PID cap, 100,000 inspected descriptors globally, 4,096 per PID;
unavailable or changed processes and reached caps are reported as partial.
PID/inode reuse and non-atomic capture prevent definitive attribution. The
analyst independently correlates matching namespace/inode and PID/start ticks.

## Collection-only workflow

Use `--artifacts-only` (alias of `--skip-archive`). The sealed directory always retains original artifacts separately and an `artifact-catalog.json` with SHA-256, byte count, format, outcome and required privacy review. See [individual artifact guide](../analyst/ARTIFACT_GUIDE.md). No desktop or API connection is required.


### Enterprise acquisition extensions (suite 3.17)

Quick retains recent authentication and audit tails and journal data. Standard
and Deep also attempt up to two or seven numeric/date-named rotations per known
log respectively; gzip files are copied as compressed evidence without deliberate
truncation. Older/unsupported rotation naming is not inferred. Classic log tails
are byte-bounded, not an exact time filter. JSON journal output preserves emitted
boot/time fields, with a legacy text fallback when the native query fails.
Journal entry caps and excluded rotations are explicit outcomes. A second bounded
procfs sample records CPU tick deltas and elapsed milliseconds, not percent CPU;
only unchanged PID/start-tick identities are associated. Unit inventory extracts
selected static directives without expanding services or executing configuration.
No direct access to other namespaces, credential stores or user home files.


## Enterprise incident workflow (3.19)

See the [Enterprise operator guide](../analyst/ENTERPRISE_GUIDE.md) for additive incident profiles, verified multihost AI export, limits, and native validation scope.


See the [Deep Forensics and AI Review guide](../analyst/DEEP_FORENSICS_GUIDE.md) for the new native readers, extended collection and verified handoffs.

Standard/Deep add container and systemd generator metadata. Use `--incident-profile custom --artifact-groups applications --include-app-logs` for explicitly authorized bounded known application logs. See [Advanced Forensics](../analyst/ADVANCED_FORENSICS_GUIDE.md).

## Evidence quality and additional metadata

See the [3.31 operator guide](../analyst/EVIDENCE_QUALITY_GUIDE.md) for collection/analysis separation, sealed collection summary, additional metadata and limits.

## Adaptive IR presets

New additive profiles: lateral-movement, data-exfiltration, insider-threat, container-incident. Sensitive collection remains explicitly opt-in. See the [Adaptive IR guide](../analyst/ADAPTIVE_IR_GUIDE.md); the planner runs independently on the analyst workstation.
