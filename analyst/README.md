# ArtifactHog Analyst — 2.5.0-rc.1

Offline timeline and candidate PID correlations from previously acquired ArtifactHog evidence. Python 3.11+ standard library, plus a trusted compiled ArtifactHog Verify. No collection, remote access, archive extraction, shell execution from evidence or automatic uploads.

From this directory:

```bash
python -m artifacthog_analysis.timeline /cases/DFIR-fixture.zip --verifier /trusted/artifacthog-verify --sha256 "$EXPECTED_SHA256" --output /analysis/timeline.json
```

Omit --sha256 only if no external trusted digest is available; internal consistency does not establish authenticity. Input must be a stable, read-only offline copy. The verifier is an operator-configured executable, never derived from case input. Files parsed by the analyst are rehashed against their manifest; ZIP paths are not extracted. Limits are 32 MiB per artifact, 128 MiB of parsed bytes, 20,000 events and 20,000 correlations. The output must be new and outside evidence. Malformed or oversized source data produces explicit coverage warnings, not silent conclusions.

Supported: Windows process/connection/MSI CSV, Linux process JSONL, ISO-time journal and classic logs, Linux audit epoch records. Timestamps without a timezone are not guessed; process or connection snapshots use collector end observations where needed. PID associations are **candidate same-acquisition links**, not proof of process identity or malicious activity. Native EVTX, browser databases, ambiguous syslog timestamps and Linux socket-to-PID ownership are not decoded. Raw log messages and command-line arguments are excluded from timeline output.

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
