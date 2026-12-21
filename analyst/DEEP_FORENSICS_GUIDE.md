# Deep Forensics and AI Review — ArtifactHog 3.23

The 3.19.1–3.23.0 roadmap is integrated into one suite release; individual
milestones describe implemented scope, not separately published tags.

## 3.19.1 — Reliability
- Live Linux process records are bracketed by PID start-tick checks. A disappearing
  or recycled PID is omitted and reported as a collection limitation.
- Log rotation enumeration is bounded and refuses final directory links. Journal
  reception, source time, artifact metadata time and collector observations are
  distinct. Journal reception is not used as a source-time correlation.
- AI derivative consumers verify exact inventory and each file against a separately
  recorded SHA-256 of SHA256SUMS, reject extra/missing files and incomplete folders,
  and recheck each chunk before parsing. SHA-256 consistency is not authenticity.

## 3.20 — Windows collection and offline parsing

On authorized Windows systems, opt in to file copies:

```powershell
.\ArtifactHog.ps1 -Profile Standard -IncidentProfile Cryptomining -IncludePrefetchFiles -OutputPath E:\Evidence
```

The opt-in copies at most 64 regular .pf files after enumerating at most 1,024
matching entries, with a 16 MiB per-file hard maximum further reduced by the
remaining policy. Selection is bounded, not exhaustive; live file mutations
are detected when possible, and failures recorded. Native files can contain
sensitive paths. Uncompressed supported Prefetch events are derived during
verified analysis; compressed MAM files remain sealed but unparsed.

For independently extracted artifact copies use the separate analyst CLI (or
the desktop Reports tab). Record the input file SHA-256 independently before
analysis. This validates the bytes of that file, not the underlying acquisition.

```sh
python -m artifacthog_analysis.native_windows --input extracted.pf --sha256 <recorded-file-sha256> --kind prefetch --output pf-analysis
python -m artifacthog_analysis.native_windows --input MFT.bin --sha256 <recorded-file-sha256> --kind mft --record-size 1024 --sector-size 512 --output mft-analysis
python -m artifacthog_analysis.native_windows --input USN-records.bin --sha256 <recorded-file-sha256> --kind usn --output usn-analysis
```

The frozen desktop equivalent is `native-windows` followed by the same arguments.
The CLI never extracts raw volumes, modifies source evidence, traverses
data runs, resolves NTFS attribute lists, carves sparse USN journals or reads
credential stores. It reads externally supplied regular files only.

| Source | Supported scope | Time semantics |
|---|---|---|
| Prefetch | Selected uncompressed SCCA v17/23/26/30/31 layouts, filename, run count and populated run slots | Artifact metadata; not proof of execution |
| MFT | Contiguous FILE records with explicit geometry, validated update sequence fixups, resident SI/FN timestamp metadata, sequence/parent references | Artifact timestamp; not a reconstructed path |
| USN | Contiguous v2/v3 records, file and parent references, reason flags and explicit filename bounds | Journal record source time; not proof of user action |
| Amcache | Explicit normalized external CSV (`amcache-csv`) | Inventory/file metadata, not necessarily execution |
| Shimcache | Explicit normalized external CSV (`shimcache-csv`) | File/entry metadata, not necessarily execution |
| SRUM | Explicit normalized external CSV (`srum-csv`) | Provider aggregate, not a network connection |

Amcache, Shimcache and SRUM native hive/ESE decoding is **not implemented**.
Use independently vetted external forensic readers to create a normalized CSV.
This tool does not guess exporter-specific aliases, units or locale. Required
Amcache/Shimcache columns: `TimestampUtc,Path,TimestampKind`; allowed timestamp
kinds: file_modified, inventory_observed, entry_modified, unknown_metadata_time.
Required SRUM columns: `TimestampUtc,Application,BytesSent,BytesReceived` with
unsigned integer byte counts and explicit timezone. External CSV lineage is
not established by its digest.

Output includes pseudonymized native_events.jsonl, coverage.json and
SHA256SUMS. Native binary `record` means 1-based byte offset of the timestamp
or record; CSV logical row uses the header as row 1. FILETIME raw 100 ns value
retained as a string; normalized timestamp uses microseconds. Unsupported
formats and malformed records report limited coverage, never fabricated times.
Native input cap 512 MiB, 200,000 emitted/omitted-record budget. Exit 2 denotes
completed limited output. No automatic secure erasure of temporary files;
use an approved private encrypted working volume.

## 3.21 — Linux

Process snapshots add selected effective capability flags, seccomp and
NoNewPrivs, PID/mount/network namespace inode identifiers and cgroup-name
runtime hints (Kubernetes, Docker, Podman, containerd, CRI-O or LXC). Hints do
not establish container identity or isolation, and no daemon API or namespace
entry is used. SysV runlevel and profile.d metadata/hashes extend persistence
coverage; file bodies are not copied.

With explicit `--include-web-logs` on web-compromise or custom web group,
Standard/Deep also acquire bounded known numeric/date rotations. Supported
Common/Combined access records become web events with pseudonymized IP,
method, status, bytes and explicit offset-derived UTC. Raw URLs, arguments,
referrers and user agents are not exported. Custom application logs, error
formats and ambiguous timestamps remain limited. Auditd records link only
within the same sealed source file, node, serial and exact UTC timestamp;
selected numeric identities and executable path are extracted from recognized
audit record types, never EXECVE arguments or PROCTITLE.

## 3.22 — ChronoForge interoperation

For a single AI-ready folder or verified enterprise bundle, independently
record the SHA256SUMS file's SHA-256. Generate a flat ChronoForge 0.4-compatible
handoff without modifying the original derivatives:

```sh
python -m artifacthog_analysis.chronoforge_bridge --input incident-ai --sha256 <recorded-manifest-sha256> --output chrono-input
chronoforge artifacthog-build chrono-input -o chrono-case --case-id IR-42
```

Compatible frozen CLI: `chronoforge-export`. Web events use network-category
chunks for 0.4.0 compatibility. Candidate/inventory records are omitted from
the event handoff and counted. Original evidence SHA-256, artifact reference,
original export ID, chunk digest, per-source coverage and timestamp semantics
are retained. Shared pseudonyms stay within one approved bundle; they are not
literal IPs. The bridge verifies derivative bytes, not original authenticity.
Cross-project CI uses the pinned public ChronoForge commit
6beaba3a7a0ff3057db0c1be5bbbd2ab601d5053.

## 3.23 — Evidence-bound AI review

```sh
python -m artifacthog_analysis.ai_review prepare --input chrono-input --sha256 <recorded-manifest-sha256> --output review-packet
# Review the packet locally and use the EN/ES prompt with your approved AI.
python -m artifacthog_analysis.ai_review validate --packet review-packet --sha256 <recorded-packet-checksum-digest> --response model-response.json
```

The equivalent frozen CLI is `ai-review`. The new packet includes explicit
reference IDs tied to acquisition digest, artifact ID, artifact digest and
record, a bounded event list, coverage, fixed-hour candidate links for exact
shared IP pseudonyms, bilingual review prompts, and an exact JSON response
template. Validation rejects unknown/duplicate citations, excess records and
invalid schema. It validates **citation binding only**, never correctness of
a model's conclusion, attribution, maliciousness or approval of remediation.
No model/API/network call; manually share only authorized data. Pseudonyms
are not anonymous and timestamps/relationships can remain sensitive.

## Binary layout references

- [libyal SCCA Prefetch documentation](https://github.com/libyal/libscca/blob/main/documentation/Windows%20Prefetch%20File%20%28PF%29%20format.asciidoc)
- [libyal NTFS documentation](https://github.com/libyal/libfsntfs/blob/main/documentation/New%20Technologies%20File%20System%20%28NTFS%29.asciidoc)
- [Microsoft USN_RECORD_V2](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2)
- [Microsoft USN_RECORD_V3](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-usn_record_v3)

FILE/SCCA reader logic adapted from the owner's original ChronoForge project;
no third-party parser source copied. CI fixtures are synthetic and not a
production enterprise certification. Uncompressed layouts have limited test
coverage; MAM, sparse USN, real MFT variants, registry/ESE and live tenant
validation remain future work.

## Follow-on release

See [Advanced Forensics and Evidence Corroboration](ADVANCED_FORENSICS_GUIDE.md) for the new 3.27.0 scope. The limitations above describe the original 3.23.0 milestone.
