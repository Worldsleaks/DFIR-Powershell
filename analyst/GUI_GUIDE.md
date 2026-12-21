# ArtifactHog — desktop case workspace

**Suite 3.16.2 · milestone 3.14**

ArtifactHog Desktop is a local Tkinter application layered over the verified
SQLite case API. It does not start a web server, expose a listening port,
perform remote enrichment, run collection on a target machine, or register
new MCP tools. It has no new Python package requirement, but Tk is an optional
component of your Python installation. The desktop controls use English;
reports can be generated in English, Spanish or both.

## Standalone executable

Download the Windows x64 or Linux x64 desktop binary and matching independent Verify binary from Releases; verify checksums and provenance. No installed Python is needed. Open the desktop directly (on Linux set executable permissions) or pass `--db PATH`. The binaries include Python/Tk and the EVTX worker. The Linux build targets the Ubuntu 22.04 glibc baseline, not all distributions; GUI OS libraries and an executable temporary directory must be available. Run as a normal analyst user, never elevated. The command-line entry also supports `casework` and `integrations` subcommands; see the Microsoft guide for explicit network approval. No Authenticode signature or Linux package signing is provided.

## Requirements (source distribution)

- Protected analyst workstation with Python 3.11+ and Python/Tk.
- Trusted copy of the analyst distribution and matching independent Verify
  executable for your analyst workstation.
- Optional pinned analysis dependencies for EVTX parsing (see [README.md](README.md)).
- Access-controlled local case directory, distinct from all source evidence.
  SQLite is not encrypted by ArtifactHog. Configure disk encryption, ACLs,
  backups and retention independently.

From the extracted analyst distribution, check that Tk is available:

```bash
python -m tkinter
```

This should open the small Tk demonstration window. On Windows, ensure
Tcl/Tk is included in your Python installation. On Linux, install the
matching Python Tk component through your approved package manager
(for example python3-tk on Debian/Ubuntu). macOS requires a Python build
with working Tk support. For a headless server or unsupported desktop
environment, use `artifacthog_analysis.casework` instead.

## Start the application

```bash
python -m artifacthog_analysis.gui
# Or explicitly open an existing trusted local case:
python -m artifacthog_analysis.gui --db /analysis/IR-2026-001.sqlite
```

Windows PowerShell example:

```powershell
python -m artifacthog_analysis.gui --db 'C:\Analysis\IR-2026-001.sqlite'
```

Run it as a normal analyst user, not as root or administrator. Use only a
case database created by ArtifactHog and controlled by you; arbitrary
third-party SQLite databases are not safe evidence inputs. A trusted case
database is a derived index and not the original evidence.

## Workspace navigation

| View | Operations |
|---|---|
| Overview | Case scope, host/acquisition/event/finding/IOC counts, collection/detection coverage, acquisition digests and details |
| Events | UTC search by host and event type; 100 records per page; inspect normalized fields and sealed source references |
| Findings | Bounded candidate findings; original rule priority; review disposition, analyst note and review history |
| Indicators | Register and list local exact IP or SHA-256 IOC entries; no external lookup |
| Correlations | Configure UTC window and non-global/source-time filters; inspect shared-IP and registered-file-hash candidate links and local IOC matches |
| Reports | Generate a new executive/technical report directory in English, Spanish or both, including checksums; copy the output path |

Use the row inspector below each table for the complete selected record.
The cross-host view previews at most 500 links and 500 IOC matches; displayed
and total bounded counts are shown. The report and CLI retain the full
bounded correlation result. The application does not load or render raw
log messages, command-line arguments, browser contents or arbitrary files.
It uses native text controls instead of executing or interpreting evidence
as HTML or code.

## Import a case

1. Select **New case**, choose a new SQLite filename outside evidence,
   and enter a case ID. Alternatively choose **Open case** to open an
   existing trusted local database.
2. Select **Add evidence**, enter an independently confirmed host label,
   choose a sealed ZIP or directory and the trusted Verify executable.
3. Enter the independently recorded 64-hex digest. The app explicitly
   asks for confirmation if the digest is absent, in which case verification
   establishes internal consistency only. Confirm authorization and host
   identity before starting the import.
4. The verified parser and detection engine run in a worker thread. The
   case transaction commits all derived records or rolls back. The window
   remains responsive; other operations and normal window close are
   disabled while work is running. Do not force-close the process.
5. The overview shows the acquisition coverage and the number of cases
   without independent digest comparison. An import committed with reported
   limitations is not a failed integrity check; review its coverage.

One digest or manifest is imported only once, regardless of ZIP transport
or directory copy. Case labels are operator-assigned, not authenticated
host identities. Reverify original source copies before relying on findings.

## Review and correlation

Click **Search** in Events; empty filters select all. UTC bounds must have
an explicit time zone. Click **Load findings** and select a row before
recording a disposition. Enter the analyst label and a concise review
note. This appends to application review history without modifying the
automated rule or original reference. It is not a cryptographically immutable
audit trail; do not enter credentials or unnecessary personal information.

In Indicators, use `ip:VALUE` or `sha256:VALUE` for approved local IOC
registration. A registered hash matches only captured Linux persistence
files. In Correlations, choose the time window (1–86,400 seconds), and enable
non-global IPs only for an authorized local investigation. Source-only limits
time-based IP links to source timestamps; exact registered hash links are
non-temporal. Shared infrastructure and clock skew can create benign
correlations. The case engine never treats a shared IP as proof of
communication or lateral movement.

## English and Spanish reporting

Choose **English**, **Español**, or **English + Español** in the Reports
tab. The options also exist in the CLI:

```bash
# Individual verified acquisition
python -m artifacthog_analysis.report /evidence/case.zip \
  --verifier /trusted/verify --sha256 EXPECTED_SHA256 \
  --language es --output /analysis/single-es

# Case-level reports
python -m artifacthog_analysis.casework report --db /analysis/IR-2026-001.sqlite \
  --language both --output /analysis/report-001
```

CLI defaults to English for compatibility; the desktop report selector defaults
to both. For bilingual output the new directory contains:

```text
report-001/
  en/
    executive.html
    technical.html
    technical.json
    findings.csv
    correlations.csv
    ioc_matches.csv
    reviews.csv
    SHA256SUMS
  es/
    executive.html
    technical.html
    technical.json
    findings.csv
    correlations.csv
    ioc_matches.csv
    reviews.csv
    SHA256SUMS
  SHA256SUMS
```

The root inventory contains every child report and child inventory; it is
written last only after both variants complete. Validate from the report
directory using `sha256sum -c SHA256SUMS` or the organization's approved
hash verification process. Single-acquisition reports use their established
four-file inventory per language. Single-language output preserves the
existing flat directory layout.

HTML presentation, headings, statuses, rule descriptions and recommendations
and known generated warnings are localized. JSON machine keys, stable rule
IDs, time bases, artifact names, checksums and canonical evidence fields are
preserved, with localized display fields included separately. CSV machine
headers and coded status values remain stable; generated natural-language
recommendations, finding titles and correlation limitations use the selected
language. Raw evidence text, filenames, original event fields, IOC values
and analyst notes are **not translated**. Unknown historical messages are
retained verbatim rather than guessed. Spanish headings do not imply that
an analyst note written in English was translated. Both report variants share
one verified input (individual report) or one consistent SQLite read transaction
(case report).

Use the report path shown after generation; open the HTML manually. The
desktop does not automatically launch a browser or transmit reports. The
executive report minimizes detail but is not anonymous. Inspect output before
sharing. A failed operation may leave an incomplete directory; do not use
it as a completed report.

## Validation and known limitations

The desktop and CLI share the same case limits, evidence verification, SQL
parameters, output path guards, and report generators. The optional GUI tests
include a native Tk smoke test on a Linux virtual display, plus headless
backend and bilingual report regression tests. Platform-specific appearance,
accessibility and representative Windows/macOS desktop behavior still require
manual workstation validation. No remote service or production evidence is
used by tests. Existing collectors and read-only MCP are unchanged.

## Independent artifact browser

Use the left navigation to open Artifacts without a case. Verify a sealed directory or ZIP, filter the manifest-backed rows, and select one for a local raw review copy with provenance. The overview separates collection-only from investigation. See [individual artifact guide](ARTIFACT_GUIDE.md).
