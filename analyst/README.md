# ArtifactHog Analyst — 3.35.0

[Forensic Governance operator guide](GOVERNANCE_GUIDE.md) — signed custody checkpoints, minimization policies and private citation review.

[Advanced ChronoForge integration](CHRONOFORGE_GUIDE.md) — clock-safe handoffs and exact citation round trip.

[Evidence Quality & AI Intelligence operator guide](EVIDENCE_QUALITY_GUIDE.md) — collection gaps, clock indexes, Windows native LNK header and enterprise metadata.


Offline timeline and candidate PID correlations from previously acquired ArtifactHog evidence. Python 3.11+ standard library, plus a trusted compiled ArtifactHog Verify. Default analysis has no collection, remote access, archive extraction, shell execution from evidence or automatic uploads. Authenticated integrations are separate, explicitly authorized CLI workflows.

Start with the [English user guide](USER_GUIDE.md) for a complete operator workflow,
and the [desktop and bilingual reporting guide](GUI_GUIDE.md) (milestone 3.14),
and the [multi-host case management guide](CASE_GUIDE.md) for SQLite ingestion,
cross-host correlation, built-in persistence/anomaly candidate rules, analyst
review history and executive/technical reporting (3.10, 3.12, 3.13, 3.16).
Analysis commands return exit status 2 when the verified collection is
partial or the parser reports limits; check the resulting file, warnings and
`collection_limited` separately from `analysis_limited`. Skipped and unavailable
artifacts still require operator review. Missing Sigma fields propagate unknown
through negation and boolean/quantifier conditions; only definite matches are
reported. Per-rule evaluation counters disclose unknown and eligible events.
GTI can return `reputation_unavailable`; malformed SecOps payloads and incomplete
HTTP responses are limited outcomes, not negative results. Offline MISP output
records the SHA-256 of the supplied export.

See [Microsoft Sentinel and Defender XDR](MICROSOFT_GUIDE.md) and the [synthetic validation campaign](VALIDATION.md). Native Windows and Linux x64 desktop downloads bundle Python/Tk and the parser; use the separate trusted Verify binary.

Read the [Linux replay and enterprise guide](LINUX_REPLAY_GUIDE.md) for the four new Linux candidate rules and standalone replay.

From this directory:

```bash
python -m artifacthog_analysis.timeline /cases/DFIR-fixture.zip --verifier /trusted/artifacthog-verify --sha256 "$EXPECTED_SHA256" --output /analysis/timeline.json
```

Omit --sha256 only if no external trusted digest is available; internal consistency does not establish authenticity. Input must be a stable, read-only offline copy. The verifier is an operator-configured executable, never derived from case input. Files parsed by the analyst are rehashed against their manifest; ZIP paths are not extracted. Timeline and review-copy streams use a private rehashed spool (512 MiB per member, 2 GiB cumulative); other parsers retain 32 MiB/member and 128 MiB total. Timeline preserves a global 20,000-event cap with source-fair quotas and 20,000 correlations. The output must be new and outside evidence. Malformed or oversized source data produces explicit coverage warnings, not silent conclusions.

Supported: Windows process/connection/MSI CSV, Linux process JSONL, ISO-time journal and classic logs, Linux audit epoch records. Timestamps without a timezone are not guessed; process or connection snapshots use collector end observations where needed. PID associations are **candidate same-acquisition links**, not proof of process identity or malicious activity. Native EVTX and opt-in Linux socket ownership are supported with the bounds below; browser databases and unrecognized logs are not decoded; selected ambiguous authentication records are retained with unresolved time basis. Raw log messages and command-line arguments are excluded from timeline output.

Each event cites the sealed artifact path, SHA-256 and logical record number (CSV data rows start at 2; JSONL/log lines start at 1). JSON is versioned as artifacthog.timeline/1. This is not a forensic imaging or enterprise certification.

## Reports (2.6.0 candidate)
Run from the analyst directory with Python 3.11+:

```bash
python -m artifacthog_analysis.report /evidence/case.zip --verifier /trusted/artifacthog-verify --sha256 EXPECTED_SHA256 --output /analysis/report-001
```

Creates a **new** directory with self-contained offline `report.html`, full `report.json`, `events.csv`, and `correlations.csv`, plus `SHA256SUMS`. Verify every listed report digest and the expected four-file report inventory before use. The HTML shows up to 1,000 events and links no external resources. CSV exports neutralize formula-like cells; JSON preserves normalized values. Report files contain potentially sensitive forensic identifiers: store them with approved access controls (POSIX restrictive creation modes; configure Windows ACLs separately). Neither report generation nor timeline analysis modifies evidence. An interrupted or failed write may leave an incomplete output directory; do not treat it as a finished report.

## MCP server (3.0.0 candidate)
The optional local MCP server uses the official Python SDK version specified in
`requirements-mcp.txt`. It serves only a dedicated analyst-approved folder of
immutable, verified evidence copies. Install the dependency in an isolated
environment using your organization's approved package mirror and dependency review:

```bash
python -m venv .venv
# Activate the virtual environment for your platform.
python -m pip install -r requirements-mcp.txt
python -m artifacthog_analysis.mcp_server --case-root /evidence/approved \
  --verifier /trusted/artifacthog-verify --allow-model-access
```

For a compatible host using local stdio, configure its server entry (replace
absolute paths including the virtual environment and PYTHONPATH):

```json
{
  "mcpServers": {
    "artifacthog": {
      "command": "/absolute/analyst/.venv/bin/python",
      "args": ["-m", "artifacthog_analysis.mcp_server", "--case-root", "/evidence/approved", "--verifier", "/trusted/artifacthog-verify", "--allow-model-access"],
      "env": {"PYTHONPATH": "/absolute/analyst"}
    }
  }
}
```

On Windows use the environment's `Scripts/python.exe` and Windows paths. Client
configuration conventions differ; this example is for hosts using the
`mcpServers` convention. No remote HTTP listener exists.

| Tool | Purpose |
|---|---|
| list_cases | Opaque IDs for up to 100 direct-child case copies |
| verify_case | Reverify integrity using the fixed trusted verifier |
| get_acquisition_summary | Collection outcome counts |
| search_timeline | UTC range and event-type filters; at most 100 results |
| get_evidence_reference | Source SHA-256, record and candidate PID correlations |

Only normalized timestamps, event types, numeric process/port/event IDs and
approved provenance values are returned; raw evidence, filenames of cases,
process names, IP addresses, log messages and arbitrary filesystem access are
not exposed. This is data minimization, **not anonymization**. Even redacted
forensic results may be sensitive; a host may transmit them to a remote model.
Obtain authorization before using the explicit `--allow-model-access` flag,
and apply the organization's evidence handling and AI policies. Run as an
unprivileged analyst on offline copies mounted read-only. The MCP tool annotations
are advisory; the actual scope is enforced by the catalog, fixed executable,
verification, typed filters and bounded result set. No collection, commands,
network lookups, file export or remediation tools are registered.

The optional `--expected-digests` accepts a trusted operator-provided JSON
object mapping opaque case IDs (from list_cases) to independently recorded
SHA-256 hashes. Restart after changing the case catalog. A verification without
an independent digest checks internal consistency only. The server serializes
case analyses (one at a time), re-verifies on each query, and is intended for
stable offline copies, not concurrently changing or actively hostile filesystems.

### 3.0.0-rc.2 reliability and coverage

- Use Verify 2.2.0-rc.3 or later for v1 status validation. An evidence hash/reread failure aborts timeline, report and MCP queries; parser/budget limitations set `analysis_limited` and per-artifact `coverage`.
- Linux procfs TCP/UDP IPv4 and IPv6 records are normalized from sealed snapshots on amd64, arm64, ppc64le and s390x. Unknown capture architecture is reported rather than inferred. Snapshot time is collector-end observation; no Linux PID ownership is invented.
- MCP searches support `offset` (0–20,000) with at most 100 results per call and a `next_offset` when more results exist in the bounded parsed subset.
- Once verified, a case ID is bound to the first evidence digest during the server session. Replacement with new content requires an analyst-reviewed restart. This session binding is not an independently recorded external digest. Event IDs are scoped to evidence digest and analysis version; do not compare IDs across parser versions.
- The report checksum inventory is written last. Validate all four expected filenames and SHA-256 values; an incomplete output is not a finished report. No claim of signature or forensic authenticity is made.


## Advanced workflows (3.7)

Use an isolated Python 3.11+ environment and a trusted, current Verify
executable. Install pinned optional analysis dependencies from an approved mirror:

```bash
python -m pip install -r requirements-analysis.txt
```

All examples assume execution from the analyst directory. Replace paths and use
independently recorded SHA-256 values with `--sha256` when available. Outputs
must not already exist. Keep source evidence read-only, with controlled access
to temporary storage and reports.

| Milestone | Workflow |
|---|---|
| 3.1 | Timeline automatically decodes sealed `Event Viewer/*.evtx` with python-evtx; 12 files, 2,000 records/file, 15 seconds/file, existing byte/event limits. Allowlisted System and EventData fields only; unsupported records are marked limited. |
| 3.2 | Read opt-in Linux socket owner JSONL, match network namespace + inode and PID + start ticks. No definitive PID assignment or cross-namespace association. |
| 3.3 | Local Sigma YAML files: explicit Windows/Linux logsource, named selections, mapping AND/list OR, exact/wildcard and literal contains/startswith/endswith/all, boolean and/or/not/parentheses. No regex, aggregation, keywords, arbitrary fields, aliases or full Sigma specification. See the expanded 3.9 subset below. Windows process creation uses genuine Security 4688/Sysmon 1 events, not snapshots. Network category includes observation snapshots. |
| 3.4 | MISP JSON Event/Attribute exports, exact ip-src/ip-dst matching against observed local/remote IPs. No API/network access, no domain/hash intelligence and no source/destination direction inference. |
| 3.5 | Compare independently verified manifests and process/network observation counts. Explicit same-host confirmation and matching reported hostname/platform required. No claim of authenticated machine identity or installation/deletion. |
| 3.6 | Native age X25519 recipient encryption of verified ZIPs, validated decryption and detached Ed25519 signatures of exact manifest bytes. Keys operator-managed. |
| 3.7 | Timesketch CSV/JSONL (datetime, message, timestamp_desc), ECS-compatible NDJSON subset, coverage metadata and SHA-256 inventory. Local/remote roles preserved rather than guessing source/destination. |

```bash
python -m artifacthog_analysis.advanced sigma /cases/case.zip --verifier /trusted/verify --rule /rules/local.yml --output /analysis/sigma.json
python -m artifacthog_analysis.advanced misp /cases/case.zip --verifier /trusted/verify --misp-export /intel/export.json --output /analysis/misp.json
python -m artifacthog_analysis.advanced compare /cases/earlier.zip --other /cases/later.zip --confirm-same-host --verifier /trusted/verify --output /analysis/comparison.json
python -m artifacthog_analysis.advanced export /cases/case.zip --verifier /trusted/verify --output /analysis/platform-export
```

For Sigma, use curated rules with a resolved logsource and supported fields, e.g.:

```yaml
title: Synthetic example
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: synthetic.exe
  condition: selection
```

Sigma processes up to 50 rules, 200,000 event/rule evaluations and 5,000 hits;
MISP input is limited to 16 MiB, 100,000 attributes, 10,000 IPs and 5,000 hits.
Exit status 2 means bounded/unsupported results; 1 means operation failure.
Matches are investigative leads, not verdicts. Export interoperability must be
validated with your deployed Timesketch/Elastic versions before production use.

### Chain of custody

Install a trusted native [age](https://age-encryption.org/) executable separately.
Generate and store the private identity securely outside case paths; an age
recipient is public, not a password. Do not pass private keys or passwords on
the command line. Use a protected workstation; decryption creates a temporary
plaintext ZIP, removed on normal completion/failure (not secure erasure).
The target filesystem must support hard links for atomic no-overwrite publication.

```bash
age-keygen -o /keys/case-identity.txt
age-keygen -y /keys/case-identity.txt
python -m artifacthog_analysis.advanced encrypt /cases/case.zip --verifier /trusted/verify --age /usr/bin/age --recipient AGE_PUBLIC_RECIPIENT --output /secure/case.zip.age
python -m artifacthog_analysis.advanced decrypt /secure/case.zip.age --verifier /trusted/verify --age /usr/bin/age --identity /keys/case-identity.txt --sha256 EXPECTED_PLAINTEXT_SHA256 --output /analysis/decrypted.zip
openssl genpkey -algorithm ED25519 -aes-256-cbc -out /keys/manifest-private.pem
openssl pkey -in /keys/manifest-private.pem -pubout -out /keys/manifest-public.pem
python -m artifacthog_analysis.advanced sign /cases/case.zip --verifier /trusted/verify --key /keys/manifest-private.pem --prompt-key-password --output /secure/manifest.sig
python -m artifacthog_analysis.advanced verify-signature /cases/case.zip --verifier /trusted/verify --key /keys/manifest-public.pem --signature /secure/manifest.sig
```

The signature covers the exact manifest bytes and the verifier checks its sealed
members. Trust requires an independently authenticated public key. It is not a
timestamp authority, certificate chain or signature of the ZIP transport bytes.
Keep the external archive digest and custody records separately. The MCP remains
redacted, read-only and local stdio; no encryption, signing, network or export
tools are registered.

## Expanded Sigma and ATT&CK (3.9)

The original `advanced sigma` command now supports:

- `1 of selection_*`, `all of selection_*`, `1 of them`, `all of them` (underscore-prefixed selectors excluded from `them`), parentheses, and up to five condition strings interpreted as OR.
- `contains`, `startswith`, `endswith`, `all`, `cased`, `cidr`, integer `gt/gte/lt/lte` and `fieldref` on mapped fields; literal bracket and escaped wildcard matching. No arbitrary regex, keyword-only detections, `exists`/null tests, binary modifiers, correlation rules or aggregation.
- Sysmon process creation/termination, file creation/deletion, Windows Security logon events 4624/4625, explicit PowerShell and Task Scheduler channels, and snapshots. No fabricated Linux process-creation events.
- Rule UUID, severity level, SHA-256 of exact rule bytes, and declared `attack.tXXXX[.YYY]` and recognized tactic tags. ATT&CK counts are **rule-event match counts**, not unique incidents or independently validated tactics. No inferred attacker attribution.

Directional fields `SourceIp`, `DestinationIp`, `SourcePort`, `DestinationPort` are only populated when explicitly available in EVTX. Use ArtifactHog snapshot fields `LocalAddress`, `RemoteAddress`, `LocalPort`, `RemotePort` for local/remote socket observations. These roles are not equivalent. The same rule may require separate mappings for other SIEMs. Unsupported rules are explicitly returned; no-match and partial results do not prove absence.

```yaml
title: Synthetic monitored network range
id: 12345678-1234-1234-1234-123456789abc
level: medium
tags:
  - attack.command_and_control
  - attack.t1071.001
logsource:
  product: linux
  category: network_connection
detection:
  selection_range:
    RemoteAddress|cidr: 192.0.2.0/24
  selection_port:
    RemotePort|gte: 443
  condition: all of selection_*
```

These rule tags are illustrative, not assertions about the reserved test IP range.

## Authenticated integrations (3.8 and 3.11)

Run on the protected analyst workstation, not the acquired endpoint. Core
analysis and the MCP remain offline. The integrations CLI uses the Python
standard library and verified TLS; it neither uploads files nor writes to
remote cases, rule sets, intelligence collections or detections. API schema
and authorization/error handling are tested using synthetic mocked responses,
not live customer subscriptions. Obtain explicit organizational approval first.

### Stage 1 — plan locally

```bash
python -m artifacthog_analysis.integrations plan --evidence /cases/case.zip \
  --verifier /trusted/verify --sha256 EXPECTED_SHA256 --output /analysis/ioc-plan.json
```

This does not call any service. It proposes up to 1,000 distinct eligible
observed IPs with counts and up to 20 evidence references per IP, including
source-record hashes. Review the plan; select **only** authorized indicators
for a specific service. `--allow-private-ip` is available for authorized
organizational MISP/SecOps usage, never for GTI. The optional
`--evidence ... --verifier ... --sha256 ...` flags on live commands independently
verify the case and attach matching local IP references without transmitting
the case digest, artifact paths, process names or evidence data.

Use repeated `--indicator ip:VALUE`, `domain:VALUE`, or `sha256:VALUE` (up to 10)
or an operator-reviewed UTF-8 `--indicator-file /secure/approved.txt` containing
one typed indicator per line. The file is not an evidence manifest or plan
JSON. Only IP indicators can be linked automatically to the timeline;
domains and file hashes must be explicitly supplied by the operator.
Never look up a manifest or evidence ZIP digest as if it were a malware hash.
Prefer a protected indicator selection file over shell history.

### Stage 2 — authenticated MISP (3.8)

Provision a restricted, read-only MISP API key in
`ARTIFACTHOG_MISP_API_KEY` via your approved secret manager or shell environment;
do not commit secrets. Use your trusted HTTPS instance base URL (optionally a
simple application subpath). Example placeholders:

```bash
python -m artifacthog_analysis.integrations misp --misp-url https://misp.example.org \
  --indicator-file /secure/approved.txt --allow-network --approve-indicators \
  --output /analysis/misp-live.json
```

The documented `POST /attributes/restSearch` is a read-only query; it matches
IP source/destination, domain/hostname or SHA-256 attribute types exactly and
excludes deleted attributes. First 100 rows per type/indicator; reached
limits are partial. No modification, publication or synchronization.
The offline `advanced misp` command remains independent.

### Stage 3 — Google SecOps Chronicle v1 (3.11)

Configure the Google Cloud project, region and SecOps instance UUID.
Use a short-lived OAuth2 token from an approved identity with the
`chronicle.events.udmSearch` permission. Supply it securely through
`ARTIFACTHOG_SECOPS_TOKEN` (e.g. from authorized gcloud/impersonation).
No service-account JSON is required or consumed by ArtifactHog.

```bash
python -m artifacthog_analysis.integrations secops --project YOUR_PROJECT \
  --region eu --instance YOUR_INSTANCE_UUID --indicator-file /secure/approved-ips.txt \
  --start 2026-01-01T00:00:00Z --end 2026-01-02T00:00:00Z --limit 200 \
  --allow-network --approve-indicators --output /analysis/secops.json
```

The command constructs a Chronicle `v1/...:udmSearch` YARA-L 2.0 query only
from validated IP literals in principal, target and src roles. Explicit
inclusive/exclusive UTC interval, maximum seven days, at most 500 returned
events. Returned events are rechecked for exact approved IPs and time
range; output includes only event timestamp/type/ID, product and matched
indicator/role. No raw UDM, usernames, unrelated IPs, ingestion, SOAR
changes or arbitrary query execution. Partial results are flagged
(`moreDataAvailable`, limits or omitted records).

### Stage 4 — VirusTotal / Google Threat Intelligence (Mandiant)

Use the current Google TI API v3, shared with VirusTotal. The API migration
guide identifies this as the successor to Mandiant Advantage Threat
Intelligence v4. Put the approved key in `ARTIFACTHOG_GTI_API_KEY`.
**GTI/VT warns that queried indicators may enter shared datasets**; never
look up confidential, internal, personal or sensitive investigation
indicators. Public addressing alone does not establish shareability.

```bash
python -m artifacthog_analysis.integrations gti --indicator-file /secure/approved-public.txt \
  --allow-network --approve-indicators --acknowledge-shared-dataset \
  --include-gti-context --output /analysis/gti.json
```

GET-only IP/domain/SHA-256 reports, no submissions, scans, downloads, URLs,
file contents or private IPs. The `x-tool: ArtifactHog` header requests
GTI assessment where available. Optional `--include-gti-context` requests
at most 20 associations per indicator (campaigns, reports, threat actors,
malware and related objects where entitled), preserves provider-declared
origin, and marks only origin "Google Threat Intelligence" as curated.
This is not independent attribution. Ordinary VT keys may lack GTI
scores/context; a 404 is not a benign verdict and a 403 is not a negative hit.
Mandiant legacy API credentials are not consumed.

### Operational limits and API references

All live commands require both `--allow-network` and
`--approve-indicators`; GTI also requires its separate shared-dataset
acknowledgment. Credentials never appear in the report or request URLs.
Direct HTTPS only, default certificate verification and system trust,
no redirects, implicit proxies, remote next-links or retries.
Max 2 MiB response per request, 15-second I/O timeout and bounded read
window; stop on authentication, quota or transport/server failure. Response
SHA-256 hashes identify bytes received; raw responses are not retained.
Outputs are new files with source references, query outcomes and UTC run
timestamps. Exit 2 indicates partial results; exit 1 indicates an operation
failure. Test permissions, provider entitlements, routing and response
coverage in a staging tenant before operational use.

- [MISP OpenAPI](https://www.misp-project.org/openapi/)
- [Sigma rule specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html)
- [Chronicle v1 UDM search](https://docs.cloud.google.com/chronicle/docs/reference/rest/v1/projects.locations.instances/udmSearch)
- [GTI IP lookup and sharing warning](https://gtidocs.virustotal.com/reference/ip-info)
- [Mandiant Advantage API migration](https://gtidocs.virustotal.com/docs/mati-api-migration-guide)

## Individual evidence artifacts

Use the [collection-only and artifact review guide](ARTIFACT_GUIDE.md) to review a verified catalog or create an individually hashed raw working copy, with no case database or AI connection.

## AI-ready export (3.18.0)

Use the independent `python -m artifacthog_analysis.ai_export` command or the standalone Analyst binary with `ai-export`. See [AI-ready guide](AI_READY_GUIDE.md). No graphical session or external AI account required.


## Enterprise incident workflow (3.19)

See the [Enterprise operator guide](ENTERPRISE_GUIDE.md) for additive incident profiles, verified multihost AI export, limits, and native validation scope.


See the [Deep Forensics and AI Review guide](DEEP_FORENSICS_GUIDE.md) for the new native readers, extended collection and verified handoffs.

See [Advanced Forensics & Evidence Corroboration](ADVANCED_FORENSICS_GUIDE.md) for native REGF/ESENT/XPRESS scope, explicit source-clock handling and additional-evidence review.

## Adaptive Incident Response

See the [Adaptive IR guide](ADAPTIVE_IR_GUIDE.md) for verified scenario-based complementary acquisition planning, standalone CLI, Reports GUI and English/Spanish plans. No automatic collection, remediation, or transfer.

## Multi-host forensic investigation

See [Multi-host guide](MULTIHOST_GUIDE.md) for a checksum-gated enterprise bundle workflow, per-acquisition plans, provenance-linked peer/hash candidates, timeline reference index and bilingual reports.
