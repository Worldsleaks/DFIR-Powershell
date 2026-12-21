# Evidence quality and AI intelligence — 3.31.0

This integrated milestone targets 3.27.1–3.31.0. Use only on authorized systems,
preserve original sealed evidence, and run offline analysis on a separate trusted
workstation. A verified hash establishes integrity of the exported bytes, not
that every relevant event was acquired or that the source is authentic.

## 1. Collection only (Windows and Linux are independent)

Windows PowerShell 5.1/7:

```powershell
.\ArtifactHog.ps1 -OutputPath E:\Evidence -CaseId IR-EXAMPLE -Profile Standard -ArtifactsOnly
# Explicitly authorized additional current-account metadata and native execution:
.\ArtifactHog.ps1 -OutputPath E:\Evidence -Profile Deep -IncludeUserArtifactMetadata -IncludeNativeExecutionFiles -IncludePrefetchFiles -ArtifactsOnly
```

Linux:

```sh
./artifacthog-linux-amd64 --out /approved/evidence --case-id IR-EXAMPLE --profile standard --artifacts-only
./artifacthog-linux-amd64 --out /approved/evidence --profile deep --incident-profile cryptomining --artifacts-only
```

Do not rerun into an existing evidence directory. Each invocation creates a new
collection; failed or interrupted data is retained. The new sealed
`collection-summary.json` lists recorded outcomes and all non-Collected
sources for operator review. Read `acquisition-status.csv` for details and
`artifact-catalog.json` for individual files and digests.
Collection statuses are not malware verdicts. Collection byte/time controls
remain best effort for Windows cmdlets and sealing time is outside the collection
deadline. The Linux process enumeration and chunk count are now explicitly bounded.

## 2. Windows deep evidence

Standard/Deep add machine startup and top-level task file inventories and
selected event-channel configuration (enabled, retention mode, counters and
size). Extra NTFS, Group Policy and User Profile Service events are attempted
only when installed and within profile policy. Log counters describe current
configuration, not uninterrupted historical retention. File timestamps describe
metadata, not execution; access times may be disabled or stale.

`-IncludeNativeExecutionFiles` additionally attempts selected BAM/DAM value
names/types (known current-control-set keys; no binary payloads or complete
SYSTEM hive). `-IncludeUserArtifactMetadata` enables current-account LNK,
automatic/custom JumpList file metadata and UserAssist value names/types
(no registry value decoding, no other user's profile, no link resolution).
The metadata can contain personal filenames and registry names. Browser history
opt-in now uses bounded live copies, rejects reparse ancestors, and caps Firefox
profile discovery. Windows live-copy race conditions and locked files remain.

An externally extracted Shell Link can be inspected with a separately recorded
digest without resolving the target or interpreting optional areas:

```sh
artifacthog-desktop-linux-amd64 native-windows --input example.lnk --sha256 <recorded-sha256> --kind lnk-header --output lnk-analysis
```

The reader implements only the 76-byte ShellLinkHeader (Microsoft
[MS-SHLLINK §2.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)).
Target creation/access/write FILETIME and low 32 bits of target size are
metadata carried in the shortcut, not shortcut creation or execution times.
It does not interpret target paths, arguments, extra blocks or JumpList containers.
Existing MFT/USN readers still require separately extracted verified streams;
no raw-volume acquisition, dirty-hive replay or complete UserAssist/BAM/DAM/
JumpList decoding is implemented. Native ESENT/XPRESS limits from 3.27.0 remain.

## 3. Linux enterprise evidence

Standard/Deep supplement existing runtime/persistence/log collection with
fixed shallow metadata of CRI-O/containerd and systemd runtime directories,
and Nginx/Apache/httpd/PostgreSQL/MySQL/Tomcat/Redis/RabbitMQ configuration
directories. No configuration contents, daemon sockets or namespace entry.
Directory metadata now includes inode, device, hard link count, ctime and atime
in addition to mtime/owner/mode. ctime means inode change, not creation.
The process snapshot includes a kernel-reported executable link suffix
` (deleted)` indicator, not recovery of deleted file contents or proof of malware.
Regular files that mutate while copied are explicitly marked Partial, and
incomplete rotation discovery is reported. Alternate or custom install locations
are not silently discovered; ACLs/xattrs and deleted open-file contents are not
acquired. The current namespace and privilege boundaries remain in force.

## 4. AI-ready export — no GUI or network required

```sh
artifacthog-desktop-linux-amd64 ai-export CASE --verifier VERIFY --sha256 <recorded-sha256> --output NEW_AI
```

Read `00_case_context.json`, `01_collection_coverage.json`,
`03_evidence_gaps.json` first. The family matrix is representative, not a
percentage or applicability assessment. It distinguishes not recorded,
unavailable, skipped, failed, partial, no data, not parsed, parser limited,
and parsed. Any missing source calls for an analyst review, not a mandatory
recapture of all sources. Interpret specific outcomes and alternative sources.
`02_artifact_index.json` and `04_timeline_index.json` identify relevant chunks
and exact clock-basis ranges. Each chunk has independent case context and a
reference with original artifact hash, locator semantics and record ordinal.
Collector observation times are now exported under `observation_utc`, not
`timestamp_utc`. Journal reception and metadata clocks remain distinct.
The timeline index is not a second duplicate timeline or chronological sort.

Use `ANALYSIS_PROMPT_EN.md` or `ANALYSIS_PROMPT_ES.md`; attach relevant
pseudonymized chunks only after authorization. Default pseudonyms are not
anonymization. The new fields do not include raw command arguments, registry
values, browser history or application configuration. The chunk count budget
is at most 10,000 (lower for small payload budgets); file/record caps and
omissions remain explicit. All outputs are covered by derivative checksums.
Use the established `ai-review` preparation, validation and corroboration
workflow for citation-bound hypotheses. No AI endpoint is contacted.

## 5. Repeat acquisition and compare

The existing verified same-host comparison now provides unchanged artifact
count and acquisition status/membership transitions. Reacquire independently
and confirm the same reported host; a missing file in the next package is
not proof of deletion. No on-endpoint resumable/incremental skipping or
merging of incomplete directories is performed. Verify now rejects duplicate
or case-aliased acquisition status entries, which are ambiguous even when
their manifest hashes agree. Older ambiguous packages require manual review.

## 6. Validation scope

Unit and synthetic campaigns test metadata, gap semantics, privacy, chunk limits,
clock distinction, native LNK header and preserved source references. Native
Windows/Linux CI and release gates must succeed before stable publication.
No production server certification, full disk/memory acquisition, or complete
coverage of enterprise applications is claimed.
