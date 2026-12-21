# ArtifactHog — multi-host case management and reporting

**Suite 3.16.2** · Milestones 3.10, 3.12, 3.13 and 3.16

This workflow runs entirely on a protected analyst workstation with Python
3.11+ (standard-library SQLite) and a trusted ArtifactHog Verify executable.
Install the optional analysis dependencies as described in [README.md](README.md)
to enable native EVTX parsing. There is no server, agent, cloud storage or
new MCP write tool. The case database is an **index of derived observations**,
not the original evidence, signed custody record or a replacement for a SIEM.

## 1. Create a case and import verified evidence

Use an access-controlled local directory, separate from all source evidence.
SQLite databases and reports contain potentially sensitive normalized
identifiers, source paths (database only), event details, indicators and
analyst notes. SQLite is **not encrypted by ArtifactHog**, and the review
history is not cryptographically immutable. Use your organization's volume
encryption, ACLs, backup and retention policies. Never accept arbitrary
third-party SQLite databases as evidence; only open local databases you
created and control. Avoid network filesystems and simultaneous untrusted
writers.

Examples below use a POSIX shell and illustrative paths. On Windows use the
same Python module flags with the corresponding Windows paths and executable.

```bash
DB=/analysis/IR-2026-001.sqlite
VERIFY=/trusted/artifacthog-verify-linux-amd64
python -m artifacthog_analysis.casework init --db "$DB" --case-id IR-2026-001

python -m artifacthog_analysis.casework add --db "$DB" --host-id endpoint-a \
  --evidence /evidence/endpoint-a.zip --verifier "$VERIFY" --sha256 EXPECTED_SHA256_A

python -m artifacthog_analysis.casework add --db "$DB" --host-id endpoint-b \
  --evidence /evidence/endpoint-b.zip --verifier "$VERIFY" --sha256 EXPECTED_SHA256_B
```

Replace the placeholder digests with independently recorded 64-hex SHA-256
values. Directory inputs use the hash of the manifest; ZIP inputs use the
complete archive hash. Confirm the identity of each endpoint independently
and choose a stable analyst-assigned `--host-id`. Use the same ID for
repeat acquisitions of one host; never rename the same host to create
cross-host links. Host labels are not authenticated machine identities.

A new acquisition is verified using the fixed trusted executable and each
parsed member is rehashed before use. The transaction inserts acquisitions,
normalized events, local detection candidates and selected IP/file-hash
observations together, or rolls back. The evidence digest and sealed
manifest digest are independently unique to prevent counting a directory
and its ZIP transport copy twice. The import stores version, UTC interval,
collection outcomes, parsing/detection coverage and digest validation
flags, not raw logs or command-line arguments. The source copy location is
held in the database only to prevent writes into evidence, not shown in
reports. Reverify original sources before relying on derived results.
Existing databases are not silently migrated or reanalyzed; use a new
database and reimport verified evidence if a new parser version is needed.

## 2. Explore case scope and findings

```bash
python -m artifacthog_analysis.casework status --db "$DB"
python -m artifacthog_analysis.casework events --db "$DB" --host-id endpoint-a \
  --event-type network_connection --start 2026-01-01T10:00:00Z \
  --end 2026-01-01T11:00:00Z --limit 100 --offset 0
python -m artifacthog_analysis.casework findings --db "$DB" --limit 100
```

Event search is ordered by UTC, evidence digest and event ID, with inclusive
time filtering and pages of up to 500 records. Continue with `next_offset`.
Event IDs are **not global**; use evidence SHA-256 plus analyst version
and event ID together. Acquisition IDs and finding IDs retain provenance.
Status includes acquisition/host/event/finding/observation/IOC/review counts.
A nonzero reported limit with a valid output is not an integrity failure.

## 3. Local persistence and anomaly detection

Each import runs the versioned built-in ruleset `artifacthog.local/3`.
To run independently on a single verified copy without SQLite:

```bash
python -m artifacthog_analysis.detections /evidence/endpoint-a.zip \
  --verifier "$VERIFY" --sha256 EXPECTED_SHA256_A \
  --output /analysis/endpoint-a-detections.json
```

| Rule | Candidate condition | Priority |
|---|---|---|
| AH-WIN-001 | Explicit System SCM 7045 / Security auditing 4697 service-install event | Medium |
| AH-WIN-002 | Explicit Security auditing 4698/4702 scheduled-task registration/modification | Medium |
| AH-WIN-003 | Security Eventlog 1102 audit-log clear | High |
| AH-WIN-004 | Captured service executable explicitly in a recognized temporary directory | Medium |
| AH-WIN-005 | Captured scheduled-task executable explicitly in a recognized temporary directory | Medium |
| AH-LNX-001 | Nonempty regular /etc/ld.so.preload metadata | High |
| AH-LNX-002 | World-writable regular system service, loader or system cron file metadata | High |
| AH-LNX-003 | Non-root-owned regular system service/loader file metadata | Medium |
| AH-LNX-004 | Known system persistence symlink lexically targets /tmp, /var/tmp or /dev/shm | Medium |
| AH-LNX-005 | At least five normalized SSH failures from one explicit IP within 600 seconds with resolved clocks | Medium |
| AH-LNX-006 | Root sudo command explicitly references a temporary executable | Medium |
| AH-LNX-007 | Explicit Linux process executable metadata identifies memfd | Medium |
| AH-LNX-008 | At least three distinct account password changes within 60 seconds with resolved clocks | Medium |
| AH-LNX-009 | Known mining tool name in process metadata (exact name/basename) | Medium |
| AH-XPL-001 | Process image explicitly observed in a recognized temporary directory | Low |
| AH-WIN-006 | At least five normalized Security auditing 4625 records from one explicit source IP within 600 seconds | Medium |

For the Windows Security event definitions, see Microsoft Learn:
[4697](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4697),
[4698](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4698),
[4702](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4702),
[1102](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102)
and [4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625).

Priorities are **suggested investigative urgency**, not CVSS scores,
confirmed malware or incident severity. The ruleset only emits candidates
from allowlisted artifact paths, Windows channels/providers and normalized
fields. It does not execute files, follow persistence symlinks, expand
environment variables, copy sensitive command arguments or read configuration
contents. Linux persistence rules inspect captured metadata only, not the
actual target paths. The failure burst uses source timestamps; the first
qualifying burst per IP in an acquisition is emitted with its five source
records. It is not proof of brute force. Temporary path rules are intentionally
narrow; ambiguous service paths, unrecognized architectures, omitted artifacts,
missing log channels, inaccessible files or missing EVTX dependencies limit
coverage. No learned baseline or complete persistence scanner is claimed.
Use the separate Sigma workflow for supported local Sigma rule definitions.

The detection JSON contains rule ID, title, priority, candidate confidence,
artifact/record/SHA-256 references, bounded details, suggested next steps
and source coverage. Records retain UTC source or observation time where
available. Unresolved Linux source clocks carry an explicit basis and are excluded from time-dependent analysis. Missing or partial inputs do not establish absence of activity.

## 4. Register approved indicators and review candidates

The IOC index is entirely local. Register IPs or SHA-256 hashes selected by
the analyst. IPs include eligible private enterprise IPs; special-use
loopback, multicast, link-local and unspecified addresses are rejected.
SHA-256 lookup matches only captured Linux system persistence file hashes,
not arbitrary executable hashes. Domains and external reputation queries
are separate, opt-in [SOC workflows](README.md#authenticated-integrations-38-and-311).
Do not use the digest of a ZIP or manifest as a malware hash.

```bash
python -m artifacthog_analysis.casework ioc-add --db "$DB" \
  --indicator ip:192.0.2.10 --note "Synthetic example; replace with approved IOC"
python -m artifacthog_analysis.casework ioc-add --db "$DB" \
  --indicator sha256:REPLACE_WITH_APPROVED_64_HEX_FILE_HASH --note "Reviewed file hash"
python -m artifacthog_analysis.casework ioc-list --db "$DB"
```

Use a finding ID from `findings`. Reviews append a history record, preserving
the rule's original priority and references. Use `unreviewed`,
`investigating`, `dismissed` or `confirmed` as an explicit **analyst**
disposition; confirmed means the analyst confirmed the finding in context,
not that the software independently proved compromise. Notes are local,
printable, up to 512 characters; do not enter credentials or unnecessary
personal information. Labels use 1–64 letters, digits, dot, underscore
or hyphen, beginning with a letter or digit.

```bash
python -m artifacthog_analysis.casework review --db "$DB" \
  --finding-id FINDING_ID --disposition investigating --analyst analyst-01 \
  --note "Validate against change record and source event"
python -m artifacthog_analysis.casework review-history --db "$DB" --finding-id FINDING_ID
```

## 5. Cross-host correlation

```bash
python -m artifacthog_analysis.casework correlate --db "$DB" \
  --window-seconds 3600 --output /analysis/cross-host.json
```

The detector links an exact, eligible IP on distinct operator-labelled
hosts when two normalized observations are within the specified UTC
time window (1–86,400 seconds; default one hour). It retains original
roles (snapshot remote address or explicit EVTX source/destination), time
basis and source hash, and emits the first qualifying pair per IP and
host pair. It never joins on PID, hostname alone, fuzzy names, or guessed
network direction. A shared DNS server, NAT address, proxy or legitimate
service is a common benign explanation. Clock skew and non-atomic capture
limit temporal interpretation. A match does **not** show traffic between
the two endpoints, lateral movement, common compromise or attacker identity.

- Only global IPs are automatically correlated by default.
- Use `--include-private-ip` only when authorized to correlate non-global
  enterprise addresses within the protected local case.
- Use `--source-only` to exclude collector-end observations from time-based IP
  links. This does not exclude exact non-temporal hash links.
- Independently of these IP-link filters, the IOC index returns exact
  matches for explicitly registered indicators with provenance. If an
  operator-registered persistence-file SHA-256 occurs on multiple distinct
  hosts, the engine adds a non-temporal shared-file-hash candidate with one
  reference per host. Equal file hash does not prove execution or maliciousness.

## 6. Executive and technical reports

Use `--language en` (default), `--language es` or `--language both`.
The bilingual mode creates en/ and es/ subdirectories with their own
checksums and a final root inventory. For the desktop workspace and localized
report formats see [GUI_GUIDE.md](GUI_GUIDE.md).

```bash
python -m artifacthog_analysis.casework report --db "$DB" \
  --window-seconds 3600 --output /analysis/IR-2026-001-report
(cd /analysis/IR-2026-001-report && sha256sum -c SHA256SUMS)
```

The report uses a consistent SQLite read transaction and creates a **new**
directory outside the database and recorded evidence roots. It includes:

| File | Content |
|---|---|
| executive.html | Aggregate scope, priorities, analyst dispositions, coverage and recommended next actions; no raw IOC values or analyst notes |
| technical.html | Evidence digests, host labels, parser/detection coverage, findings, original references, correlated observations and review history |
| technical.json | Full structured technical findings, cross-host links, IOC matches, review history, provenance and coverage |
| findings.csv | Findings with priority, disposition, evidence hash, references, details and recommendation |
| correlations.csv | Shared IP or registered persistence hash candidate links |
| ioc_matches.csv | Exact indicator observations with host, evidence, time basis, role and provenance |
| reviews.csv | Append-only application review history |
| SHA256SUMS | Checksums of the seven report files; written last |

HTML is offline, escaped and contains no external scripts/resources. Large
technical tables display up to 1,000 records each; the full bounded result
is in the JSON/CSV files. CSV cells are neutralized for spreadsheet formula
safety. Confirm the exact seven-file inventory and verify SHA-256 before
using a report. A failed operation may leave an incomplete output directory;
do not label it finished. Reports do not reread the source evidence, nor do
they certify the database. Executive output is minimized but not anonymized;
review it before sharing.

## 7. Limits, exit codes and deployment

Per-case caps: 50 acquisitions, 250,000 normalized events, 20,000 findings,
300,000 observations, 1,000 registered IOC values, 20,000 reviews and a
1 GiB SQLite main database (temporary/journal/report storage excluded).
Ingestion is transactional; exceeding a database cap aborts that import.
Detection uses the normal verified artifact byte/event budget, up to 10,000
records per persistence input, 2,000 findings and 5,000 file-hash observations
per acquisition. Correlation is capped at 5,000 candidate links, 300,000
pair checks and 5,000 IOC matches. Caps and missing detection sources
produce reported limitations. These are storage/record bounds, not wall-clock
guarantees. Use a protected local disk and verify capacity before ingestion.
The case database contains derived data; preserve original evidence and
independent digests even when rebuilding the index.

Exit codes: 0 = success without reported limits; 1 = operation/integrity/
schema failure; 2 = output or committed import with reported limitations
(or CLI argument usage error). Read JSON flags and check expected output
before treating code 2 as success. Missing/partial sources and no external
digest are visible in case coverage. Validate the actual data collection
scope, time zone/clock accuracy and host labels before using any candidate.

Test first using synthetic cases and authorized lab endpoints. Validate
Windows event provider/channel availability, Linux persistence inventory
permissions, legitimate administration/installer false positives, duplicated
ZIP imports, multiple host identities, shared enterprise services,
UTC/observation filters, review history and output checksums. No
enterprise certification, automatic containment or real-tenant testing
is implied. The existing MCP interface remains a redacted read-only
offline evidence catalog, not a SQLite case editor or network connector.

In 3.16.1 unresolved Linux authentication clocks are excluded from temporal correlations and time-filtered queries, but explicit source IP observations remain available for exact IOC matching. Re-ingest evidence into a new case to apply the updated ruleset; retain old cases for audit. See [Linux replay guide](LINUX_REPLAY_GUIDE.md).
