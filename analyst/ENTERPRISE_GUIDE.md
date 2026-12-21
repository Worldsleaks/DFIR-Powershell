# Enterprise Incident Response — 3.19

ArtifactHog remains local-first: collect on each authorized endpoint, transfer sealed copies through the organization's evidence channel, verify on a separate analyst workstation. No remote execution, agent deployment, automatic enrichment, credential acquisition, or upload.

## Select incident and depth independently

Linux:

```sh
./artifacthog-linux-amd64 --profile quick --incident-profile cryptomining --case-id IR-42 --out /approved/evidence
./artifacthog-linux-amd64 --profile standard --incident-profile ssh-intrusion --out /approved/evidence
./artifacthog-linux-amd64 --profile standard --incident-profile web-compromise --include-web-logs --out /approved/evidence
./artifacthog-linux-amd64 --incident-profile custom --artifact-groups filesystem,sessions --artifacts-only
```

Windows (PowerShell):

```powershell
.\ArtifactHog.ps1 -Profile Quick -IncidentProfile Cryptomining -CaseId IR-42 -OutputPath E:\Evidence
.\ArtifactHog.ps1 -Profile Standard -IncidentProfile Ssh-Intrusion -OutputPath E:\Evidence
.\ArtifactHog.ps1 -IncidentProfile Custom -ArtifactGroups filesystem,execution -ArtifactsOnly
```

| Incident | Linux additive coverage | Windows additive coverage |
|---|---|---|
| General | Existing baseline | Existing baseline |
| Cryptomining | Early CPU tick sample even in Quick; temporary-directory metadata | Defender/Sysmon/PowerShell priority; Prefetch inventory; execution-source availability; Temp metadata |
| Ssh-Intrusion | Existing SSH/audit logs; bounded failed logins; temporary-directory metadata | Security/System and remote-session channels prioritized; Temp metadata |
| Web-Compromise | Shallow Temp metadata; explicit opt-in to known nginx/Apache/httpd log tails | Application/Sysmon priority; default IIS log directory inventory only; Temp metadata |
| Ransomware | Temporary-directory metadata | Execution-source availability and Temp metadata |
| Custom | Allowlisted filesystem, sessions, web groups | Allowlisted filesystem, execution, sessions, web groups |

Incident profiles do not enable process arguments, browser history, or socket owner acquisition automatically. Web log tails can contain query parameters, identifiers, session material or other sensitive data. Use the extra flag only with authorization; `--skip-logs` takes precedence. Raw logs remain local. The AI adapter parses recognized common/combined access-log lines into pseudonymized IP, HTTP method/status, byte count and source UTC; omits URL, user, referrer and user agent. Error logs and unsupported formats are recorded as unparsed. These derived access records are not yet part of the multihost correlation index. The Windows inventory is shallow, at most 5,000 entries per source; Linux inventories are shallow and capped; no file bodies are collected by these additions. Timestamps are file metadata, not execution evidence. Availability of Amcache, SYSTEM (Shimcache backing hive), or SRUM does not prove records exist; no native decoding of these formats, MFT or USN is performed. Custom web paths, IIS content, rotated custom web logs and native access failures require ad hoc collection.

## Incident bundle (headless; no GUI required)

Set up an operator-owned manifest in a private local directory. Each source is an original ZIP with its externally recorded archive SHA-256, or a sealed directory with its externally recorded manifest SHA-256. Labels are operator assignments, not authenticated machine IDs. At most ten acquisitions. Optional registered SHA-256 values permit exact shared persistence-file hash candidate links.

```json
{
  "schema": "artifacthog.enterprise.case/1",
  "case_id": "IR-42",
  "sources": [
    {"host_id":"server-a","path":"linux-a.zip","sha256":"REPLACE_WITH_64_HEX_DIGEST"},
    {"host_id":"server-b","path":"windows-b.zip","sha256":"REPLACE_WITH_64_HEX_DIGEST"}
  ],
  "registered_sha256": []
}
```

```sh
python -m artifacthog_analysis.enterprise bundle --manifest approved.json --verifier ./artifacthog-verify-linux-amd64 --output incident-ai
# Equivalent frozen desktop CLI: artifacthog-desktop-linux-amd64 enterprise bundle ...
```

Read `00_incident_context.json`, `01_correlations.json`, and the per-acquisition coverage/index before any conclusions. Every acquisition receives independently usable AI chunks under its own folder; shared pseudonyms preserve exact within-bundle IP and host label relationships without storing the secret. Pseudonyms are not anonymization. `02_source_timeline.jsonl` is a bounded cross-host source-time subset (50,000 rows, separate from richer individual chunks). IP links use source timestamps only, a default 30-minute window and global IPs by default; `--include-private-ip` is explicit. Registered hash links are non-temporal. Shared infrastructure and clock skew can mislead. The case DB is temporary, never exported. Per-acquisition chunk payload budget is 32 MiB; catalog/checksum metadata are additional. See coverage and omissions. Exit 0 means no recorded limitation, 2 means completed but limited, 1 means failure. Never share a directory with `INCOMPLETE`. HTML summaries are bilingual; CSV/JSON preserve candidate references. Review all derived content before sharing with ChatGPT or an internal model. Cite original hashes and record identifiers, treat evidence as untrusted text.

## Offline SIEM query plans

```sh
python -m artifacthog_analysis.enterprise query-plan --indicator ip:8.8.8.8 --start 2026-01-01T00:00:00Z --end 2026-01-02T00:00:00Z --acknowledge-sensitive
```

Generates fixed, validated Google SecOps YL2 and Sentinel/Defender KQL queries for operator-selected IPs and supported SHA-256 tables, with explicit UTC time bounds. No requests are issued; output contains real selected identifiers. Existing opt-in connectors handle approved live requests. No live tenant validation is implied.

## MCP

Existing local read-only MCP catalog now provides paginated `get_collection_coverage` and `get_findings`, with source hashes, artifact IDs and candidate rule metadata; no raw messages or arbitrary file names. Every request reverifies the approved evidence, requires the existing model-access consent, and keeps arbitrary paths out of tools.

## Validation scope

Synthetic positive, benign, integrity-tamper, privacy, query-injection, and profile policy tests run in CI; the native frozen desktop campaign checks a directory + ZIP enterprise export and its recursive checksums. Enterprise production host matrices, real organizational logs, live tenant/API checks, full NTFS and native Windows artifact decoding, and independent forensic certification remain separate validation projects.
