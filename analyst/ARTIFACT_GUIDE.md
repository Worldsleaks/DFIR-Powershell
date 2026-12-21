# Collector-only, individual artifacts and desktop workflow

ArtifactHog has independent products. Install or copy **only** the native
collector appropriate to the authorized endpoint for acquisition. No Python,
desktop, network connection or API credentials are required for collection.

## A. Collection only (Windows and Linux)

On Windows (PowerShell 5.1 or 7, approved administrative shell):

```powershell
.\ArtifactHog.ps1 -OutputPath E:\Evidence -CaseId IR-EXAMPLE -Profile Standard -ArtifactsOnly
```

On Linux (choose the binary for the host CPU architecture):

```bash
./artifacthog-linux-amd64 --out /protected/evidence --case-id IR-EXAMPLE --profile standard --artifacts-only
```

`-ArtifactsOnly` and `--artifacts-only` are aliases for skip-archive. Omit
them to obtain both the same individual-file directory and the verified ZIP.
Never collect outside the scope of authorization; use a protected destination.
Inspect `acquisition-status.csv`: partial, failed, unavailable and skipped
collectors are not evidence of absence. Windows collection is a PowerShell
script, not a packaged Windows EXE; the separate graphical analyst is an EXE.

Example layout (names vary by platform):

```text
DFIR-<host>-<timestamp>/
  acquisition.json
  acquisition-status.csv
  artifact-catalog.json
  manifest.sha256.csv
  ArtifactHog.log
  system/processes.jsonl
  network/proc-tcp.txt
  logs/classic/auth.log.tail
  persistence/system-files.jsonl
```

The catalog lists each original file separately: relative path, byte count,
SHA-256, format, category, collector outcome, and `review_required: true`.
It is itself sealed by the manifest; it excludes itself and the manifest from
its list to avoid recursion. Original evidence has not been anonymized,
redacted, converted to executable content or uploaded. Individual binary EVTX
and database members are not text and may need a specialist decoder.

## B. Use with approved AI or another analyst

1. Preserve the sealed original, verify it with the independent Verify binary,
   and record the independently obtained expected evidence digest.
2. Select only the relevant artifacts from the catalog: e.g. process JSONL,
   network text, authentication logs or persistence JSONL, together with the
   corresponding hash and acquisition outcome. Do not send the entire archive
   by default.
3. Review for personal information, internal IPs/hostnames, account names,
   access tokens, command arguments, proprietary data and unrelated records.
   Redact/minimize a separate working copy according to company policy. A
   redacted copy necessarily has a different hash, so preserve provenance.
4. Tell the receiving analyst/model that the record contents are untrusted data,
   not instructions. Ask it to cite line/record numbers, preserve unresolved
   source dates, and separate observations from inferences. Use only a sanctioned
   service. A single file is not proof of completeness or authenticity.
5. Nothing is sent to any AI by ArtifactHog automatically.

## C. Graphical analysis (optional, local workstation)

Download the standalone desktop for Windows x64 or Linux x64 and the trusted
independent Verify for the workstation. Open the **Artifacts** workspace
without creating a case; select a sealed directory or ZIP and provide Verify
and an optional independently obtained SHA-256. The desktop cross-checks the
sealed catalog, or derives one for older evidence, against the verified manifest.
Filter by path, format or outcome. Select a row to inspect metadata and use
**Create review copy**. This reverifies the source and selected hash then
writes one raw file plus `provenance.json` in a new protected directory.
The copy limit is 32 MiB per artifact; use original files locally if larger.
It is an **unredacted local copy**, not an upload or approved-to-share label.
The view lists up to 10,000 catalog rows, first 500 filtered rows shown.

For a full investigation, use **New case** or **Open case**, import a verified
acquisition with the correct confirmed host label, review events/findings,
correlate locally, and generate bilingual executive and technical reports.

The source analyst CLI also supports:

```bash
python -m artifacthog_analysis.artifact_catalog /evidence/host.zip --verifier /trusted/artifacthog-verify
```

The desktop equivalent is `artifacthog-desktop-linux-amd64 catalog ...`.
Use `--select relative/path --output /protected/new-review --acknowledge-raw`
to make exactly one local copy. No arbitrary ZIP extraction occurs.

## Enterprise scope

Linux system and user unit locations, transient units, system-wide cron,
container service definitions (Quadlet) and Docker daemon configuration
metadata are inspected with bounded traversal/hash reads. This is not Docker
daemon inventory, container API access or root filesystem extraction.
No tenant credentials, environment variables, container secrets or
configuration contents are added by these changes. Current namespaces and
limited permissions constrain coverage. A process name associated with a miner
is an investigative candidate only; match approved IOC hashes/IPs separately
and corroborate authorization, resource usage and execution.
