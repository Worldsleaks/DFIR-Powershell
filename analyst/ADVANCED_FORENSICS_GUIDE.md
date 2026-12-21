# Advanced Forensics and Evidence Corroboration — 3.27

The five milestones 3.23.1–3.27.0 are delivered together in one suite.
Every new decoder is deliberately scoped, with explicit limitations.

## Enterprise source clocks (3.23.1)

RFC3339/ISO timestamp prefixes with an explicit UTC offset (including a space
separator), RFC5424 syslog, and priority-prefixed legacy syslog are recognized.
RFC5424 structured data and message bodies are not emitted. Short systemd journal
timestamps describe journal reception, not necessarily event occurrence.
Ambiguous legacy times remain unresolved. Never infer year or historical time
zone from collection time or the filename. A fixed UTC offset is NOT a time zone.

For a **single host**, only when an independently known year and fixed offset
are applicable to **every supplied legacy record** (no DST transition/rollover):

```sh
python -m artifacthog_analysis.linux_replay --input auth.log --legacy-year 2026 --legacy-offset=+01:00 --output replay.json
```

Record the basis for the context separately in your case. Such records are tagged
`operator_context`, excluded from automatic source-time candidate rules, and
included in separate coverage counts. Unknown offset, ambiguous year, invalid
date and mixed offsets must remain unresolved. Never guess based on filenames.
The replay remains unverified external evidence.

## Windows native formats (3.24)

```powershell
.\ArtifactHog.ps1 -Profile Deep -IncludePrefetchFiles -IncludeNativeExecutionFiles -OutputPath E:\Evidence
```

The new opt-in attempts bounded regular copies of Amcache.hve and SRUDB.dat
(up to 512 MiB each subject to operator policy) and saves **only** the binary
AppCompatCache value, not the SYSTEM hive. Raw files may be sensitive, locked
or dirty; a live copy is not a snapshot. Failures are recorded. No VSS creation,
repair, credential hive collection or full SYSTEM hive collection. If locked,
use an independently authorized offline acquisition and analyze the copied file.

```sh
python -m artifacthog_analysis.native_windows --kind amcache --input Amcache.hve --sha256 EXPECTED_SHA256 --output amcache-analysis
python -m artifacthog_analysis.native_windows --kind shimcache --input extracted-SYSTEM.hve --sha256 EXPECTED_SHA256 --output shimcache-analysis
python -m artifacthog_analysis.native_windows --kind shimcache-blob --input Shimcache.bin --sha256 EXPECTED_SHA256 --output shimcache-value-analysis
python -m artifacthog_analysis.native_windows --kind srum --input SRUDB.dat --sha256 EXPECTED_SHA256 --output srum-analysis
python -m artifacthog_analysis.native_windows --kind prefetch --input SAMPLE.pf --sha256 EXPECTED_SHA256 --output pf-analysis
```

The desktop frozen CLI accepts `native-windows` and the same options.

| Reader | Actual coverage | Time/locator |
| --- | --- | --- |
| Amcache | Clean REGF v1.3+; selected allocated InventoryApplicationFile keys, lower-case path or name; bounded named/value/subkey cells | Registry key last-write (metadata); 1-based hive byte offset |
| Shimcache | Clean SYSTEM hive current control set or extracted value, Win10 48/52-byte header + 10ts entries, bounded segmented registry value | File-modified metadata; 1-based logical value offset |
| SRUM | **Windows analyst host only**; native ESENT engine, read-only attached private copy; network usage table, app map, OLE timestamp, bytes sent/received | Provider aggregate, logical table row ordinal; no connection or destination IP |
| Compressed Prefetch | **Windows analyst host only**; MAM 04 XPRESS Huffman via OS API, 16 MiB output cap | Decoded SCCA byte offset; original compressed file hash retained |

MAM checksum variants, legacy Shimcache and Amcache layouts, dirty hive/DB log
replay, unsupported ESE providers, and native SRUM/XPRESS decoding on Linux
are not implemented. No carving, repair, raw-volume reads, native full-hive
recovery or transaction-log replay. Clean structure does not prove acquisition
authenticity. SRUM OLE time is normalized using provider UTC semantics and
does not represent a per-connection timestamp. Temporary files are not securely
erased; use an authorized encrypted analysis volume, ideally an isolated lab.

Reference formats: [REGF](https://github.com/libyal/libregf/blob/main/documentation/Windows%20NT%20Registry%20File%20%28REGF%29%20format.asciidoc),
[AppCompatCache](https://github.com/libyal/winreg-kb/blob/main/docs/sources/system-keys/Application-compatibility-cache.md),
[SRUM](https://github.com/libyal/esedb-kb/blob/main/documentation/System%20Resource%20Usage%20Monitor%20%28SRUM%29.asciidoc),
[ESENT read procedure](https://learn.microsoft.com/en-us/windows/win32/extensible-storage-engine/reading-data-from-the-database)
and [XPRESS decompression](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtldecompressbufferex).

## Linux advanced enterprise acquisition (3.25)

Standard and Deep profiles include bounded shallow live metadata from selected
Docker, rootful Podman/CRI-O storage, containerd runtime namespace, kubelet,
LXC and systemd generator directories. Names, file mode, owner, size and
modification time are metadata, not proof of running workloads; no daemon socket,
namespace entry, pod secret, environment, config content or workload file body.
Rootless/custom paths and deeper runtime layouts are not exhaustively covered.
Persistence inventory expands known systemd, container and Kubernetes configuration
paths; files are metadata/hash only. Collection status exposes missing sources.

Opt in to potentially sensitive logs from **known fixed paths**, including
bounded PostgreSQL versioned log discovery, MySQL/MariaDB, Redis, MongoDB,
RabbitMQ and HAProxy:

```sh
sudo ./artifacthog-linux-amd64 --profile deep --incident-profile custom --artifact-groups applications,filesystem --include-app-logs --out /mnt/evidence --case-id IR-042
```

The resulting raw log tails/rotations are sealed and require privacy review.
AI derivatives parse explicit UTC/offset envelopes, selected PID and severity
where recognized (including MongoDB JSON and PostgreSQL UTC prefix). They
exclude SQL, queries, application message bodies, URLs, credentials and raw
JSON. Unsupported local time and application formats remain limited. Use custom
approved ad hoc acquisition for nonstandard paths, app logs and containers.

## Reproducible corpus (3.26)

Run from the repository root:

```sh
python analyst/tests/corpus_327.py /tmp/artifacthog-synthetic-corpus
cd analyst
python -m unittest discover -s tests -p test_corpus_327.py -v
```

The generator creates deterministic binary REGF/SCCA and text bytes plus SHA-256
inventory; `tests/corpus/EXPECTED.json` states expected semantics. Tests exercise
dirty hives, malformed Shimcache, untrusted messages, explicit/unresolved times,
native metadata, overlap rejection and corroboration. Windows CI additionally
creates a synthetic ESE database and XPRESS compressed fixture using OS APIs;
non-Windows tests explicitly skip these two native tests. Frozen release
campaign exercises registry readers and additional corroboration. This is
synthetic ground truth with bounded coverage, not certification or a corpus of
real production systems.

## Additional evidence corroboration (3.27)

First create a normal review packet and validate the model response using
[the deep forensics guide](DEEP_FORENSICS_GUIDE.md). Prepare a **distinct** review
packet from additional authorized evidence and independently record both
SHA256SUMS digests. The analyst writes a typed test plan; the free-text
hypothesis never becomes executable logic.

Example plan (hypothesis indexes are 1-based; choose a bounded UTC interval):

```json
{
  "schema": "artifacthog.hypothesis_plan/1",
  "tests": [
    {
      "hypothesis_index": 1,
      "event_type": "log_event",
      "start_utc": "2026-01-02T03:00:00Z",
      "end_utc": "2026-01-02T04:00:00Z",
      "support": {"action": "ssh_failure"},
      "counter": {"action": "ssh_success"},
      "min_count": 1
    }
  ]
}
```

```sh
python -m artifacthog_analysis.ai_review corroborate --packet review-packet --sha256 PRIMARY_MANIFEST_SHA256 --response model-response.json --additional extra-review --additional-sha256 EXTRA_MANIFEST_SHA256 --plan plan.json --output corroboration
```

Frozen command: `ai-review corroborate`. Exit 2 represents completed limited
analysis, not a confirmed verdict. Output has referenced supporting/counter
observations, counts, excluded overlaps, untested hypotheses and its own
SHA256SUMS. Only exact allowlisted enumerations and bounded numeric fields,
true source timestamps, ≤31-day windows and ≤100 tests are accepted.
Matching content or acquisition digests are excluded; identical additional
artifact records do not inflate counts. Different content is not necessarily
independent provenance; pseudonyms across packets cannot be linked.
No matches means insufficient evidence, never disproof. Counter observations
are other matching records, not a semantic refutation. Analyst interpretation
remains mandatory. No remote AI/API calls or response execution.
