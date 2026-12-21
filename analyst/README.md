# ArtifactHog Analyst — 2.5.0-rc.1

Offline timeline and candidate PID correlations from previously acquired ArtifactHog evidence. Python 3.11+ standard library, plus a trusted compiled ArtifactHog Verify. No collection, remote access, archive extraction, shell execution from evidence or automatic uploads.

From this directory:

```bash
python -m artifacthog_analysis.timeline /cases/DFIR-fixture.zip --verifier /trusted/artifacthog-verify --sha256 "$EXPECTED_SHA256" --output /analysis/timeline.json
```

Omit --sha256 only if no external trusted digest is available; internal consistency does not establish authenticity. Input must be a stable, read-only offline copy. The verifier is an operator-configured executable, never derived from case input. Files parsed by the analyst are rehashed against their manifest; ZIP paths are not extracted. Limits are 32 MiB per artifact, 128 MiB of parsed bytes, 20,000 events and 20,000 correlations. The output must be new and outside evidence. Malformed or oversized source data produces explicit coverage warnings, not silent conclusions.

Supported: Windows process/connection/MSI CSV, Linux process JSONL, ISO-time journal and classic logs, Linux audit epoch records. Timestamps without a timezone are not guessed; process or connection snapshots use collector end observations where needed. PID associations are **candidate same-acquisition links**, not proof of process identity or malicious activity. Native EVTX, browser databases, ambiguous syslog timestamps and Linux socket ownership are not decoded. Raw log messages and command-line arguments are excluded from timeline output.

Each event cites the sealed artifact path, SHA-256 and logical record number (CSV data rows start at 2; JSONL/log lines start at 1). JSON is versioned as artifacthog.timeline/1. This is not a forensic imaging or enterprise certification.

## Reports (2.6.0 candidate)
Run from the analyst directory with Python 3.11+:

```bash
python -m artifacthog_analysis.report /evidence/case.zip --verifier /trusted/artifacthog-verify --sha256 EXPECTED_SHA256 --output /analysis/report-001
```

Creates a **new** directory with self-contained offline `report.html`, full `report.json`, `events.csv`, and `correlations.csv`. The HTML shows up to 1,000 events and links no external resources. CSV exports neutralize formula-like cells; JSON preserves normalized values. Report files contain potentially sensitive forensic identifiers: store them with approved access controls (POSIX restrictive creation modes; configure Windows ACLs separately). Neither report generation nor timeline analysis modifies evidence. An interrupted or failed write may leave an incomplete output directory; do not treat it as a finished report.
