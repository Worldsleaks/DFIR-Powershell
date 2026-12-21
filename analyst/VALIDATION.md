# ArtifactHog 3.16.2 forensic validation campaign

This is a deterministic synthetic ground-truth campaign, not an independent
laboratory certification. No actual enterprise incident, production tenant,
malware payload, credentials or acquired employee evidence is used.

The release pipeline runs `analyst/tests/forensic_campaign.py` on native hosted
Windows x64 and Ubuntu 22.04 x64 with the actual independent Go verifier and the
frozen desktop executable. Publication of a stable suite is gated on each
campaign, the collector/verifier/analyst suites and exact asset hashes.

| Scenario | Expected result |
|---|---|
| Windows directory, Linux ZIP, benign directory | Actual verifier accepts sealed evidence and external expected digest, event provenance and status envelope |
| Windows temporary service/task | Exactly AH-WIN-004 and AH-WIN-005 candidate findings |
| Linux synthetic preload, permissions, ownership and symlink metadata | Exactly AH-LNX-001 through AH-LNX-004 candidate findings for the exercised metadata; synthetic authentication/proc records additionally exercise AH-LNX-005 through AH-LNX-008 |
| Benign Windows service control | No candidate findings for the exercised rules |
| Multi-host correlation and local IOC registration | One shared-IP candidate link between the two labelled hosts; three exact IOC observations; one review; partial coverage disclosed |
| Bilingual report | 16 hashes in root inventory, matching canonical findings, redacted arguments, escaped HTML and CSV formulas |
| Tamper, incorrect hash, duplicate manifest | All rejected; previous case rows and database foreign keys intact |
| Frozen native desktop | Verified import with actual verifier, seven views, event query and bilingual export; Windows also decodes a real synthetic EVTX with the frozen worker; both native executables run the unverified synthetic Linux replay and check all four replay rules; verify catalog and raw single-artifact copy integrity |

Run the source investigation campaign locally (from repository root, trusted
matching verifier executable required):

```bash
PYTHONPATH=analyst python analyst/tests/forensic_campaign.py \
  --verifier /trusted/artifacthog-verify-linux-amd64 --output validation.json
```

Add `--desktop /trusted/artifacthog-desktop-linux-amd64` under a graphical session
or Xvfb to exercise the packaged interface. On Windows run the equivalent with
PowerShell and set PYTHONPATH to the analyst directory. See the native workflow
for generation of an optional synthetic EVTX fixture. Test directories are
temporary; the JSON record includes suite, source commit, operating system,
scenario results and counts. The CI package includes validation JSON and build
dependency manifests for both architectures; release assembly checks they are
bound to the actual release commit and binary digest.

The campaign verifies synthetic positive and negative controls but does not
estimate real-world false-positive/negative rates. It does not cover every
enterprise configuration, legacy Linux ABI, endpoint protection policy or
production API schema. Component collectors and verifier retain their own RC
versions and limitations. Live tenant tests, native ARM/other architecture
desktop tests, independent custody assessment and manual accessibility checks
remain future work.

The campaign uses isolated synthetic evidence and unprivileged containers. Real enterprise server deployment, privileged Docker host configuration testing and live tenant integration remain pending.


## Enterprise incident workflow (3.19)

See the [Enterprise operator guide](ENTERPRISE_GUIDE.md) for additive incident profiles, verified multihost AI export, limits, and native validation scope.


3.23 additionally gates frozen Prefetch/MFT/USN extracted-fixture decoding, ChronoForge handoff and accepted/rejected AI citation response; the Linux analyst job imports against pinned public ChronoForge 0.4 source. See [Deep Forensics guide](DEEP_FORENSICS_GUIDE.md).

### 3.27.0 advanced corpus

The repository generator `tests/corpus_327.py` and `tests/corpus/EXPECTED.json` define deterministic synthetic fixtures and expected outcomes. Windows-native ESENT and XPRESS fixtures run on Windows only; registry and additional corroboration tests also run on the frozen Windows/Linux desktop gates. See [scope and limitations](ADVANCED_FORENSICS_GUIDE.md).

### 3.31.0 quality campaign

Unit fixtures cover explicit gap dispositions, observation versus source clock, bounded chunk count, privacy, repeat-acquisition outcome transitions, and native Shell Link header validation. The frozen campaign additionally requires both new indexes, bilingual prompts and a verified native LNK header derivative. Native release validation records are emitted by CI; no production environment certification is claimed.

Confirmed v3.31.0 release: all 22 jobs passed, including native frozen Windows/Linux quality checks. [Release workflow run](https://github.com/Worldsleaks/ArtifactHog/actions/runs/50789504213) and [validation records in release assets](https://github.com/Worldsleaks/ArtifactHog/releases/tag/v3.31.0).

### 3.32.0 adaptive IR campaign

Synthetic tests cover both platform matrices, all ten scenarios, deterministic plans, hash tampering, cross-export and inconsistent disposition failures, privacy constraints, and legacy matrix handling. Frozen campaigns require the adaptive_ir_checked flag and verify the bilingual output and derivative checksums. Native collector presets are tested without enabling optional sensitive sources. Production validation is separate.

Confirmed [v3.32.0 stable release](https://github.com/Worldsleaks/ArtifactHog/releases/tag/v3.32.0): all 22 validation/publication jobs passed, including native standalone Windows/Linux adaptive planning, and all 21 distribution assets were uploaded. [Release workflow run](https://github.com/Worldsleaks/ArtifactHog/actions/runs/50792935321). Local Python: 122 tests, 113 passed, 9 native-dependent skips; 8 packaging checks passed. Private external Linux text replay is separate from sealed-acquisition planning and is not public corpus evidence.

### 3.33.0 multi-host campaign

Synthetic tests include mixed Windows/Linux source-clock peer candidates, narrower-window negative controls, repeated host labels, hash inventory without event time, excluded loopback, missing peer scope, duplicate artifact overlap, observation clocks, parent/child tamper and cross-wired record detection, caps and deterministic outputs. Frozen desktop campaign verifies two-host plans, timeline, bilingual output and checksum inventory; packaging requires the multihost_checked flag. Production validation is separate.

Confirmed [v3.33.0 stable release](https://github.com/Worldsleaks/ArtifactHog/releases/tag/v3.33.0): 22/22 validation/publication jobs passed, including frozen positive shared-peer source-clock and negative snapshot-only controls; 21 assets uploaded. [Release workflow run](https://github.com/Worldsleaks/ArtifactHog/actions/runs/50795746555). Local Python: 130 tests, 121 passed, 9 native-dependent skips; 9 packaging checks passed. Additional local ten-acquisition synthetic load with test verifier: 1,040 scanned rows, 1,020 timeline records, 45 expected candidate pairs. This is not a production benchmark or live enterprise certification.

### 3.34.0 ChronoForge advanced campaign

Local unit tests: 135 tests, 126 passed and 9 native-dependent skips. Actual pinned ChronoForge source imported the synthetic web occurrence, retained four separate contextual records and bound the returned CF citation to its original artifact digest. Tests reject re-sealed cross-export metadata, incorrect references, observation-as-occurrence, unknown/duplicate citations and modified case outputs. Native frozen campaign uses a synthetic CF-shaped case for the return CLI; separate CI tests the real upstream import. Confirmed [v3.34.0 stable release](https://github.com/Worldsleaks/ArtifactHog/releases/tag/v3.34.0): 22/22 validation/publication jobs passed and all 21 assets uploaded; [release workflow](https://github.com/Worldsleaks/ArtifactHog/actions/runs/50798727565). Ten packaging checks passed. Additional local mixed Windows/Linux synthetic test with the real pinned ChronoForge importer: two acquisitions, three source occurrences, seven contextual records and three bound citations. Not a real enterprise deployment certification.

### 3.35.0 forensic governance campaign

Local Python: 143 tests, 134 passed and 9 native-dependent skips; 11 release packaging checks passed. Eight new synthetic tests cover role and key authorization, encrypted private key loading, wrong anchor, altered signature and truncation, two-party transfer/cancellation, independent share review, minimized and technical profiles, re-keying, malicious unstructured input, wrong/re-sealed private mapping (including a valid but cross-wired source reference), HMAC projection reproduction, per-row time precision, exact origin record validation, and mixed Windows/Linux multihost share/citation return. The frozen campaign verifies native governance share/resolve, signed checkpoints, independent reviewer and wrong anchor controls against an actual verified enterprise bundle. Confirmed [v3.35.0 stable release](https://github.com/Worldsleaks/ArtifactHog/releases/tag/v3.35.0): 22/22 validation/publication jobs passed and all 21 assets uploaded; [release workflow](https://github.com/Worldsleaks/ArtifactHog/actions/runs/50803371721). No production evidence, identity certification or GDPR compliance claim.
