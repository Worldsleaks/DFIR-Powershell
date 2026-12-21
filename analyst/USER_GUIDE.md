# ArtifactHog — Operator and analyst user guide

**Suite 3.16.1 (collector components remain RCs)**

This guide walks through a single authorized incident-response case from
acquisition to reporting. ArtifactHog is a live-triage collector and bounded
offline analysis toolkit, not a disk/memory imager, remediation agent,
complete detection engine or proof that a system is clean.

## 1. Prepare the case

1. Obtain written authorization, a case ID, approved hosts, scope and
   data-handling rules. Choose an evidence destination with sufficient free
   space for both the acquisition directory and ZIP. Keep analysis outputs,
   tools, signing keys and API credentials outside the evidence directory.
2. Use [published releases](https://github.com/Worldsleaks/ArtifactHog/releases)
   if available for the intended version. Otherwise select the successful
   validation run for the specific source commit under
   [Actions](https://github.com/Worldsleaks/ArtifactHog/actions). Download the
   Windows script or matching Linux binary, the independent Verify executable
   for the analyst workstation, and the analyst ZIP. CI artifacts expire;
   they are not permanent releases.
3. Obtain distribution checksums through an approved trusted channel; on Linux
   run `sha256sum -c SHA256SUMS` in the relevant downloaded package directory,
   or on Windows compare `Get-FileHash -LiteralPath .\ArtifactHog.ps1 -Algorithm SHA256`
   to its trusted entry. A checksum delivered with the same download alone
   does not establish authenticity. Verify release build attestations where
   available. Record tool versions and hashes in the case record.
4. Use a protected, preferably unprivileged analyst workstation for verification
   and analysis. Keep the master evidence read-only, work from a stable offline
   copy and document every transfer. On Windows configure restrictive ACLs;
   on POSIX use protected storage and restrictive permissions.

## 2. Acquire evidence

Choose the smallest scope that meets the case requirements. Profile budgets
are not hard limits on wall-clock time, disk space, or all OS activity.

| Profile | Windows total / artifact targets | Linux total / artifact limits | Collection time budget | Log behavior |
|---|---:|---:|---:|---|
| Quick | 64 / 16 MiB | 64 / 4 MiB | 2 min | Windows EVTX skipped; Linux journal/classic/kernel logs skipped by default |
| Standard | 512 / 128 MiB | 256 / 16 MiB | 10 min | 48-hour event/journal window where available |
| Deep | 2048 / 512 MiB | 1024 / 64 MiB | 30 min | 168-hour event/journal window where available |

Windows limits are cooperative, soft targets; native commands can run longer
or produce more data before the next check. Linux caps collection output and
uses cancellation/deadlines where supported; final sealing, metadata and archive
overhead are excluded. Hung filesystems and native operations may still delay
completion. The fixed analyst parsing limits remain independent of profile.

### Windows (PowerShell 5.1 or 7.x)

In an authorized PowerShell session, with the approved destination available:

```powershell
.\ArtifactHog.ps1 -OutputPath 'E:\Evidence' -CaseId 'IR-001' -Profile Standard
$LASTEXITCODE
```

For short triage use `-Profile Quick`. For broader collection, use
`-Profile Deep -EventLogHours 72 -MaxDurationSeconds 900` where authorized.
Use `-CancelFile 'E:\Control\stop.flag'` only when the operator controls the
flag path; creating it requests cooperative cancellation between collector
operations. `-SkipArchive` retains only the sealed directory.
`-IncludeBrowserHistory` and `-IncludeCommandLines` are sensitive opt-ins;
Deep does not automatically enable them. Elevation improves access but is
not automatic. For MDE Live Response, test the approved script-library and file
retrieval process, account context and size constraints before deployment.

### Linux (no runtime required on target)

Select the executable using `uname -m`: x86_64 -> amd64, aarch64 -> arm64,
ppc64le -> ppc64le, s390x -> s390x. Example on an authorized x86-64 host:

```bash
chmod +x ./artifacthog-linux-amd64
sudo ./artifacthog-linux-amd64 --out /mnt/evidence --case-id IR-001 --profile standard
rc=$?
printf 'Collector exit: %s\n' "$rc"
```

Use `--profile quick` for constrained triage or
`--profile deep --max-duration 15m --max-total-mib 512` for a policy-adjusted
run. Opt in to `--include-socket-owners` only if namespace-local candidate
socket/PID correlation is needed. `--include-command-lines` is separate and
may expose secrets. A supported SIGINT/SIGTERM requests cancellation and
sealing; do not assume SIGKILL or power loss yields valid output.

The collector detects local package managers and service tooling: Debian and
Ubuntu, RPM-based RHEL/Rocky/AlmaLinux/Amazon Linux and SUSE, Alpine/OpenRC,
and minimal/container environments. Missing tools or privileges affect
coverage. Containers see only accessible namespaces; host-wide visibility is
not implied. It does not collect through remote SSH or escape containers.

See the [Windows](https://github.com/Worldsleaks/ArtifactHog/tree/main/windows)
and [Linux](https://github.com/Worldsleaks/ArtifactHog/tree/main/linux)
references for full coverage and limitations.

### Interpret collection exit status

| Code | Action |
|---|---|
| 0 | Run finished; review all per-artifact outcomes, including unavailable and skipped. |
| 1 | Fatal error; do not treat an unsealed folder or partial ZIP as valid. |
| 2 | Acquisition partial; retain and independently verify sealed output if present, record gaps, and plan targeted follow-up. |

Inspect `acquisition.json` and `acquisition-status.csv`: Collected, NoData,
Skipped, Unavailable, Partial and Failed have distinct meanings. Record
independent ZIP SHA-256 (or manifest SHA-256 for a directory) in the custody
record immediately after acquisition and before transfer. Use
`Get-FileHash -LiteralPath 'E:\Evidence\actual-run.zip' -Algorithm SHA256`
or `sha256sum /mnt/evidence/actual-run.zip`. Never treat an untrusted sidecar
as an independent digest.

## 3. Verify on the analyst workstation

The following examples use a POSIX shell and illustrative paths. Replace each
path and placeholder with a real, authorized value. Windows PowerShell users
can use the matching `.exe` verifier and equivalent Windows paths. Set
CASE_ZIP, VERIFY and EXPECTED_SHA256 to the approved offline evidence copy,
trusted compiled verifier and independently recorded 64-hex digest.

```bash
CASE_ZIP=/cases/IR-001.zip
VERIFY=/trusted/artifacthog-verify-linux-amd64
EXPECTED_SHA256=REPLACE_WITH_RECORDED_64_HEX_SHA256
"$VERIFY" --json --sha256 "$EXPECTED_SHA256" "$CASE_ZIP"
```

Stop on failure and investigate the custody record; do not repair a manifest
or change the expected digest to make verification pass. For directory
evidence the expected digest is the hash of `manifest.sha256.csv`, not a
recursive filesystem hash. Without an external digest the verifier checks
internal consistency only. A passing verifier does not establish authenticity,
complete collection or integrity of the live endpoint itself.

## 4. Set up offline analysis and produce reports

Extract the trusted **analyst distribution**, not the case ZIP. From the
directory containing `artifacthog_analysis` and the requirements files:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-analysis.txt
mkdir -p /analysis/IR-001
python -m artifacthog_analysis.timeline "$CASE_ZIP" --verifier "$VERIFY" --sha256 "$EXPECTED_SHA256" --output /analysis/IR-001/timeline.json
python -m artifacthog_analysis.report "$CASE_ZIP" --verifier "$VERIFY" --sha256 "$EXPECTED_SHA256" --output /analysis/IR-001/report
(cd /analysis/IR-001/report && sha256sum -c SHA256SUMS)
```

Use Python 3.11 or newer; on Windows activate with
`.\.venv\Scripts\Activate.ps1`. Install optional dependencies through
your approved software mirror. Use `--help` for each Python module.
Output filenames/directories must be new and outside evidence; never reuse an
output path to overwrite results. The report directory contains HTML,
JSON, events CSV, correlations CSV and final SHA256SUMS. Check the exact
four-file inventory and hashes before sharing. Open HTML offline; use the JSON
for all normalized records. Raw evidence may contain sensitive Spreadsheet
formulas: avoid opening raw collector CSV directly in spreadsheet software.
Report CSV neutralizes formula-like cells, but reports still contain
potentially sensitive identifiers.

Interpret the result:

- `analysis_limited`: parsing failed in part, a record was omitted or a
  parsing/correlation budget was reached. Read warnings and per-source coverage.
- `collection_limited`: collection metadata or outcomes report Partial/Failed.
  A completed run can still contain skipped, unavailable or empty sources.
  Inspect `outcomes`, `coverage`, and the original status CSV.
- `source`: artifact path, logical record number and sealed SHA-256.
- `time_basis`: source timestamp or collector-end observation. Snapshot time
  does not establish process creation, login or connection establishment.
- Candidate PID/inode links are hypotheses. Capture ordering, PID reuse and
  namespace scope can affect them. Event IDs are scoped to evidence digest
  and analyst version; preserve both in notes.

Default limits: 32 MiB/artifact, 128 MiB total parsed bytes, 20,000 normalized
events and 20,000 candidate correlations; native EVTX up to 12 channels,
2,000 records and a 15-second decoder budget per channel. Oversized evidence
may be fully verified but only partly parseable.

**Timeline, report, compare, export, Sigma, MISP and integration exit status:**
0 = operation completed without a reported processing limit; 1 = failed
operation, discard incomplete outputs; 2 = output produced with limitations,
unsupported rules, missing required Sigma fields or partial collection as
applicable. Code 2 is not a detection count or an integrity failure. Argument
parser usage errors also conventionally return 2; check whether the intended
output exists and is valid. Signature/encryption/decryption operations return
0 on success; verify separately.

## 5. Run advanced offline workflows

Create a local rule file named `/rules/snapshot.yml` (synthetic example):

```yaml
title: Example Windows snapshot
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    RemotePort: 443
  filter:
    LocalPort: 80
  condition: selection and not filter
```

```bash
python -m artifacthog_analysis.advanced sigma "$CASE_ZIP" --verifier "$VERIFY" --sha256 "$EXPECTED_SHA256" --rule /rules/snapshot.yml --output /analysis/IR-001/sigma.json
python -m artifacthog_analysis.advanced misp "$CASE_ZIP" --verifier "$VERIFY" --sha256 "$EXPECTED_SHA256" --misp-export /intel/approved.json --output /analysis/IR-001/misp.json
python -m artifacthog_analysis.advanced export "$CASE_ZIP" --verifier "$VERIFY" --sha256 "$EXPECTED_SHA256" --output /analysis/IR-001/platform-export
```

This example matches known remote port 443 and a **known** local port other
than 80; if the local port is missing, the verdict is unknown, not a hit.
Review per-rule eligible, evaluated, unknown and matched event counts and
unsupported rules. Sigma is a deliberately constrained subset, not a
drop-in replacement for every community rule. Tags are rule declarations,
not independently validated MITRE ATT&CK classification. Offline MISP
matches exact IP attributes and records the intelligence export SHA-256;
matching local/remote IPs is not direction or attribution. Export the
Timesketch/ECS files into a lab first and validate mappings against your
deployed versions.

Compare two approved copies only after independently establishing same-host
identity and recording both digests. The CLI also checks reported platform
and host name; name matching is not authentication.

```bash
python -m artifacthog_analysis.advanced compare "$CASE_ZIP" --other /cases/IR-001-followup.zip --confirm-same-host --verifier "$VERIFY" --sha256 "$EXPECTED_SHA256" --other-sha256 REPLACE_WITH_FOLLOWUP_SHA256 --output /analysis/IR-001/compare.json
```

For age encryption and detached Ed25519 signatures, follow the
[chain-of-custody reference](README.md#chain-of-custody). Keep keys outside
cases, verify signatures using independently authenticated public keys and
remember that decryption temporarily writes a plaintext ZIP. A signature is
not a trusted timestamp or a signature of the ZIP transport bytes.

## 6. SOC intelligence pivots: explicitly approved only

Generate a local proposal without accessing any network:

```bash
python -m artifacthog_analysis.integrations plan --evidence "$CASE_ZIP" --verifier "$VERIFY" --sha256 "$EXPECTED_SHA256" --output /analysis/IR-001/ioc-plan.json
```

Review candidates and source references with the case owner. Prepare a
protected UTF-8 selection file, one typed value per line (`ip:VALUE`,
`domain:VALUE`, or `sha256:VALUE`), at most ten approved inputs. Never send
whole evidence, raw logs, internal investigation identifiers or manifest hashes
to a reputation service. Do not query indicators that disclose confidential
or personal information. Even public IPs can be sensitive.

| Provider | Required credential (environment) | Scope |
|---|---|---|
| MISP | ARTIFACTHOG_MISP_API_KEY | Exact read-only HTTPS lookup; first 100 rows/type |
| Google SecOps | ARTIFACTHOG_SECOPS_TOKEN | Short-lived OAuth token, authorized Chronicle instance, IP-only UDM pivot, up to 7 days and 500 events |
| VT / Google TI | ARTIFACTHOG_GTI_API_KEY | Read-only VT API v3 reputation and optional GTI associations; explicit shared-dataset acknowledgment |

Use your approved secret manager to populate environment variables; never
commit tokens or pass them in shell arguments. Authorize network access and
indicators separately using both `--allow-network --approve-indicators`.
GTI/VT also requires `--acknowledge-shared-dataset`; private IPs cannot be
sent to it. `--allow-private-ip` is only for approved internal MISP/SecOps
pivots. See [provider-specific commands](README.md#authenticated-integrations-38-and-311)
and official [Chronicle v1 UDM search reference](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/udmSearch).

Check `limited`, provider statuses and response hashes. No-match, 404,
missing reputation, authorization failures, response caps and partial
results are distinct; none is a clean verdict. External integrations have
synthetic contract tests, not live tenant certification. Validate
credential entitlements, data-sharing policy, pagination and event schemas
in a dedicated staging tenant before operational use.

## 7. Optional MCP: read-only local case review

Use the [MCP configuration reference](README.md#mcp-server-300-candidate)
to install the pinned SDK and register the local stdio server with a fixed
trusted verifier and dedicated approved case directory. The explicit
`--allow-model-access` switch is required because a model host may transmit
results elsewhere. The catalog is read-only and redacted. There are no tools
for collection, external enrichment, arbitrary commands or remediation.

Example analyst dialogue: list cases, verify the approved case, retrieve
acquisition outcomes, search for network observations in the incident UTC
window with pagination, then retrieve evidence references for relevant IDs.
Ask the model to distinguish source timestamps from observations and to cite
artifact hashes; do not ask it to assess a host as clean solely from zero hits.

## 8. Multi-host case workflow (3.16)

Use the [dedicated English case management guide](CASE_GUIDE.md) to create a
local SQLite investigation, import independently verified Windows/Linux
acquisitions, search events, register local IP and file-hash IOCs, correlate
observations across operator-confirmed host labels, review fifteen built-in
persistence/anomaly candidate rules and generate executive/technical reports.
No network or cloud service is required. Protect the derived database and
outputs separately from original evidence; they are sensitive, not encrypted
or cryptographically immutable. The existing MCP server remains read-only.

## 9. Desktop workspace and report languages (3.14)

See the [desktop and bilingual reporting guide](GUI_GUIDE.md). Run
`python -m artifacthog_analysis.gui` in a desktop session with Python/Tk.
Use the local SQLite case controls to import verified evidence, search events,
review candidates, register local IOCs, run bounded cross-host correlation
and generate English, Spanish or bilingual reports. Both the single-acquisition
report and casework report commands accept `--language en|es|both`; English
is the CLI default. The bilingual output contains separate en/es inventories
and a final root SHA256SUMS. Original evidence, stable coded values and
analyst notes are not translated.

## 10. Troubleshooting and production readiness

| Symptom | Recommended action |
|---|---|
| Verify rejects ZIP or directory | Quarantine the copy, review transfer hashes and manifest; do not bypass verification. |
| Collector returns 2 | Review per-artifact outcomes and policy limits; preserve the sealed partial acquisition. |
| Analyst returns 2 | Inspect parser warnings, collection coverage, unknown rule counts or provider status; do not treat the output as exhaustive. |
| Missing Linux ownership | Check explicit opt-in, architecture, acquisition namespace and process permissions; do not infer missing owners. |
| EVTX missing/limited | Check privileges, channel existence, profile, byte/record caps and pinned optional decoder dependency. |
| API 401/403/429 or partial | Check authorized token/entitlement, quota and limits; review before rerunning with a new output name. No automated retry or pagination. |
| Output already exists | Choose a new output path outside evidence; retain earlier results and provenance. |
| MCP case replacement rejected | Verify new copy independently and restart the authorized catalog after review. |

Before enterprise use: exercise representative Windows Server and MDE lab
endpoints, Linux distro families with full systemd/auditd and minimal
containers, non-root and elevated contexts, each target architecture,
resource exhaustion and cancellation, tampered copies, known positive/negative
Sigma rules, and authorized staging provider responses. Record versions,
expected results, observed gaps and sign-off. Passing CI alone is not
operational acceptance.

For detailed capabilities and constraints, see the packaged [Analyst
reference](README.md), [changelog](https://github.com/Worldsleaks/ArtifactHog/blob/main/CHANGELOG.md)
and [security policy](https://github.com/Worldsleaks/ArtifactHog/blob/main/SECURITY.md).

## Microsoft pivots and native desktop validation

See [Microsoft Sentinel and Defender XDR](MICROSOFT_GUIDE.md) for read-only approved IOC pivots and [forensic validation](VALIDATION.md) for the synthetic native campaign and its limitations. The [desktop guide](GUI_GUIDE.md) covers standalone Windows/Linux x64 executables and bilingual reports.

See [Linux replay guide](LINUX_REPLAY_GUIDE.md) for maintenance improvements and offline external log replay.

## Collection-only and raw individual artifact review

See [artifact workflow guide](ARTIFACT_GUIDE.md) for standalone collection, catalog selection, privacy review, and optional desktop analysis.
