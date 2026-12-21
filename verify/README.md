# ArtifactHog Verify

Version **2.2.0-rc.4** — independent, offline, read-only integrity verification of ArtifactHog Windows/Linux evidence on an analyst workstation. Requires no collector and performs no extraction, network access or live-system acquisition.

## Usage

Download the CI artifact for your analyst operating system and CPU, or build with Go 1.24+:

```sh
cd verify
go test ./...
go build -trimpath -o artifacthog-verify .
./artifacthog-verify /evidence/DFIR-example.zip
./artifacthog-verify --sha256 "$EXPECTED_SHA256" /evidence/DFIR-example.zip
./artifacthog-verify --json /evidence/DFIR-example
```

On Windows use `artifacthog-verify-windows-amd64.exe`. Set EXPECTED_SHA256 to the independently recorded digest before using the example with --sha256. Flags precede the evidence path. For a ZIP, --sha256 expects the hash of the complete archive; for a directory, it expects the digest of the manifest itself. If using the collector's .zip.sha256 sidecar, independently establish its provenance and pass only its first (64-hex) field. An untrusted sidecar is not an authenticity guarantee. With no supplied digest, the result is an internal consistency check.

Checks include:
- required metadata, log and status file presence; manifest CSV grammar, byte lengths and SHA-256 for each complete or incomplete output;
- missing, extra, duplicate, nonregular and ambiguous entries, including traversal and case aliases;
- optional BOM, CRLF, uppercase hash and legacy Windows ZIP separators; legacy unversioned envelopes and v1.0.0;
- collection status separate from integrity result; partial acquisitions may be internally consistent;
- bounded control-file reads and streaming data hashing; ZIPs are never extracted.

Limits: 16 MiB manifest and status CSV, 4 MiB acquisition metadata, 100,000 manifest files, 4,096 UTF-8 bytes and 128 components per evidence path, 64 metadata nesting levels, 64 GiB evidence and ZIP. Duplicate JSON object members and missing/null outcome counts are rejected. Empty directories are not hashed. The tool rejects unsupported versions. Metadata envelope checks are not complete JSON Schema validation; v1 status CSV semantics are checked (legacy status stays hash-only); individual platform artifacts are not semantically interpreted. File counts and byte limits do not constitute a hard RAM/CPU budget for hostile ZIP data. Use an isolated analyst workstation and a stable, read-only copy; do not verify a live mutable acquisition directory or assume resistance to concurrent malicious filesystem changes. Non-regular inputs are not supported. Legacy ODIN packages with a different layout are not supported. This does not establish forensic authenticity, custody, source completeness or the safety of opening artifact content.

Exit codes: 0 verified (or help/version), 1 verification or input failure, 2 invalid command line. JSON gives an explicit verified boolean, error if present, schema, collection status, manifest file/byte counts and digest comparison status. The verifier never modifies evidence.

### V1 status-envelope validation
For versioned v1 acquisitions, the verifier now checks the status CSV header, recognized collector outcomes, UTC timestamps, sealed sizes and agreement of per-status counts with acquisition metadata. Its JSON field `status_validated` is true on successful v1 validation; legacy unversioned evidence preserves hash-only status validation. Inconsistent sealed evidence is rejected, not modified. A pass cannot prove the truth or completeness of the recorded outcomes.
