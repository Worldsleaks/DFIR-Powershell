# Evidence contract 1.0.0

This contract covers the common acquisition envelope; platform-specific artifacts and fields are intentionally extensible. It is not a forensic imaging format, signature or proof of authenticity.

## Metadata
`acquisition.json` is UTF-8 (Windows PowerShell 5.1 may include a BOM), conforms to [acquisition.schema.json](acquisition.schema.json), and contains `EvidenceSchemaVersion: "1.0.0"` independently of the collector's software version. Times are UTC ISO 8601 with fractional seconds permitted, and CollectionEndedUtc is the end of collection before sealing. Platform-specific fields are retained; Windows Outcomes is an array of Name/Count records and Linux Outcomes is a status-to-count object. Unknown extra fields are allowed. Earlier releases lack EvidenceSchemaVersion (and Windows lacks Platform); treat them as unversioned legacy, not as v1.

## Manifest
`manifest.sha256.csv`, UTF-8 with optional BOM, has the header `Path,Bytes,SHA256`. CSV quoting and LF/CRLF are permitted. Paths are relative to the evidence root, use slash separators, are unique, and never identify the manifest itself. Each regular file in the root, including the metadata, log and status CSV, is listed exactly once. Byte lengths are nonnegative decimal integers; SHA-256 is 64 hexadecimal digits (case-insensitive). Directories are not integrity-protected. Treat paths as untrusted; reject absolute, traversal, ambiguous and duplicate paths rather than extracting archives blindly.

## Collection outcomes
`acquisition-status.csv` has the header `Artifact,Source,Status,StartedUtc,EndedUtc,Bytes,Detail`. Each row is a collector outcome, not a manifest entry: skipped/unavailable/no-data rows may have no file. Windows may leave Bytes empty; Linux records 0 for no written bytes. Collected means the requested output was written, not that every possible source was available. NoData means no data was written/produced; Skipped means operator/configuration exclusion; Unavailable means missing source or tool; Partial means an incomplete recorded result; Failed means a collector error (partial bytes may be retained). On Windows a failed write with retained data is Failed. Acquisition Status Partial indicates at least one Failed or Partial collector; CompletedWithRecordedOutcomes does not guarantee completeness. Verify 2.2.0-rc.3 checks v1 status headers, counts, UTC timestamps and reported byte sizes against the manifest; legacy status remains hash-only.

`ArtifactHog.log` records UTC acquisition activity. Evidence is not modified after manifest creation.

## Packaging and verification
A ZIP contains the evidence files and manifest at its root. Windows legacy ZIPs can contain backslash separators or empty directory entries. A separate .zip.sha256 has the ZIP hash followed by two spaces and the archive basename. A digest from the same package alone cannot establish provenance. Keep the externally recorded, trusted digest and custody record separately; validate before any extraction. Verification success only describes the checked bytes, not source authenticity, completeness, legal chain of custody or the safety of opening artifact content.

## Evolution
Additive optional fields are compatible; changes to required fields, meanings or manifest grammar require a new contract version. Consumers should reject unsupported versions rather than silently treating them as current. This contract does not retroactively alter previously collected evidence.
