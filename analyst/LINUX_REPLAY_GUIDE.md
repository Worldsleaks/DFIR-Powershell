# Linux enterprise log replay and investigation (3.16.2)

This local-first maintenance update recognizes selected SSH, sudo and PAM
authentication records from verified Linux acquisitions, as well as operator-
selected **external text exports** from one host. The latter have no ArtifactHog
acquisition seal, independent digest comparison or authenticated provenance.

## Trust boundaries and privacy

- Use authorized, protected offline copies. Never commit production logs, case
  databases, organization names, addresses, credentials or samples to GitHub.
- The external replay hashes the exact file bytes locally and uses opaque source
  labels and line numbers. It does not execute log content, resolve DNS,
  decompress archives, read executable contents or contact any remote service.
- Source log messages, command arguments, process-file content and unrelated
  identifiers are not emitted. Normalized account names and IP addresses are
  potentially sensitive and remain local. The existing MCP filters still exclude
  text identifiers and IPs. Use an access-controlled directory.
- A legacy syslog date (e.g. Jan  5 09:00:00) lacks a year or offset. It is
  retained as an unresolved source clock, not converted to UTC. Verified
  acquisition timelines use the collector observation placeholder with an
  explicit `unresolved_source` basis. External replay leaves timestamp null.
  Such records are excluded from temporal candidate rules, time-filtered case/MCP
  queries and Timesketch/ECS timestamp exports; exact local IOC matching remains
  possible. No local timezone/year inference is performed.

## Inputs and run

The normal verified acquisition path remains the recommended forensic workflow.
It parses selected messages in the captured journal and classic auth/secure logs,
and examines captured procfs process executable metadata. Only recognized,
explicit message forms are normalized; no arbitrary log parser is implied.

For external plain-text exports, supply one host's authorized text files per
invocation (up to 32 files). For example:

```bash
python -m artifacthog_analysis.linux_replay \
  --input /protected/host-auth-export.txt \
  --input /protected/host-process-export.txt \
  --output /protected/analysis/replay.json
```

With the standalone desktop binary, use the `linux-replay` subcommand followed
by the same arguments. Linux may require setting the executable permission
after checking the release digest. An existing output is never overwritten.
Exit code 2 is expected for a successful **unverified** external replay; 1
indicates invalid input, limits or a local failure. The JSON reports every
source's line/recognition/omission counts, local byte digest, candidates, exact
record references and distinct budget-limit status. For multiple hosts use
separate replay outputs; do not merge unrelated input files as one host.

## Detection additions

| Rule | Selected observation | Constraint |
|---|---|---|
| AH-LNX-005 | Five failed SSH authentications from one IP within 10 minutes | Explicit source UTC only; repeated copies do not inflate threshold |
| AH-LNX-006 | sudo root command expressly references an absolute temporary executable | No shell or symlink resolution; not a malicious verdict |
| AH-LNX-007 | Process executable metadata or explicit /proc/PID/exe symlink points to memfd | Not ordinary fd links; benign memory-backed execution is possible |
| AH-LNX-008 | Three different accounts changed passwords within 60 seconds | Explicit source UTC only; compare with authorized rotation |

Successful password/public-key SSH records and root sudo activity are searchable
observations, not suspicious verdicts by themselves. Password changes without
a resolvable source time are retained but not treated as a timed burst. An
observed memory-backed executable does not identify a miner or prove its code
was malicious. An absence of matched records cannot establish a clean host.

## Performance and limits

Per external file: 64 MiB; total: 256 MiB; 32 files; 16 KiB per log line; 20,000
normalized observations and 2,000 candidate findings. Duplicate input digests
are rejected. Large/unsupported lines and budget omissions are counted. The
parser processes individual lines and prioritizes verified volatile process and
socket observations before high-volume historical logs. Expired host
observations are removed before cross-host pair checks. Candidate windows are
bounded and known observations do not inflate burst thresholds.

Existing case databases are still readable. Analysis-version mismatch is
explicitly disclosed; create a **new case** and ingest the original independently
verified evidence again to reproduce findings with the new ruleset. Preserve the
old case and report digests for auditability.

## Validation scope

Public tests and native release campaigns use solely invented log text and
metadata, both positive and benign negative controls, repeated records, unknown
time basis, exact source references, maliciously formed input and cap handling.
Use the external replay CLI for private historical corpora. Keep the validation
results locally and compare only against documented expected observations.
This is engineering validation, not live enterprise deployment certification
or a real-world false-positive/negative estimate.

References: [RFC 3164](https://www.rfc-editor.org/rfc/rfc3164),
[journalctl](https://man7.org/linux/man-pages/man1/journalctl.1.html),
[memfd_create](https://man7.org/linux/man-pages/man2/memfd_create.2.html).

3.16.2 streams the original bytes with a bounded buffered reader, hashes them in one pass, drains oversized lines, and rejects files whose size or modification time changes while reading.

For independently known legacy year/fixed offset and RFC5424, see [Advanced Forensics](ADVANCED_FORENSICS_GUIDE.md). Operator context is distinct from source time.
