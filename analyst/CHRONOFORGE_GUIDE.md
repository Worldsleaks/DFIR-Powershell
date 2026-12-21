# Advanced ChronoForge integration — ArtifactHog 3.34

Use ArtifactHog to collect and verify authorized evidence, then ChronoForge to
reconstruct source-time activity. Both tools run offline. The bridge accepts a
single default-pseudonymized AI-ready export or an enterprise AI bundle created
with ArtifactHog 3.31 or later. It does not collect additional evidence, contact
AI providers, validate original authenticity or establish compromise. A single
export without an externally compared acquisition digest is marked limited.

## 1. Prepare and independently record the handoff

For example, use the standalone analyst desktop CLI:

```sh
artifacthog-desktop chronoforge-export --input incident-ai --sha256 "$AI_INVENTORY_SHA256" --output chrono-input
sha256sum chrono-input/SHA256SUMS
```

Source equivalent: `python -m artifacthog_analysis.chronoforge_bridge`. On
Windows, `Get-FileHash -Algorithm SHA256 chrono-input/SHA256SUMS` gives the
inventory digest. Record it separately in the case notes; do not infer trust
from recomputing a checksum after transfer. Keep the original AI export and
verified acquisition immutable. Use a fresh output directory outside evidence.
A failed write leaves an INCOMPLETE marker. Exit 2 means no source-time events;
review the contextual records instead of starting ChronoForge.

| File | Purpose |
| --- | --- |
| `bridge-index.json` | Acquisition digests, original export IDs, scope, coverage, counts and limitations |
| Standard category JSONL chunks | Only source-time occurrences; source basis is translated to ChronoForge's recognized `source_timestamp` |
| `contextual-records.jsonl` | Other records including collector observations, uncertain times, journal reception, artifact and aggregate timestamps, inventories and indicators; every record has a source reference |
| `bridge-references.jsonl` | Stable AHCF IDs, original manifest/evidence/artifact SHA-256, chunk SHA-256, logical record and locator, source and observation clocks; imported events include exact bridge row |
| `coverage_*.json`, `gaps_*.json`, `clock-index_*.json`, `artifact-index_*.json` | Independently indexed per-acquisition coverage, gaps, original clock ranges and source catalog |
| `SHA256SUMS` | Exact derivative inventory; separately record its digest |
| `review-request-template.json` | Typed request for exact ChronoForge event citations |

Only source-time occurrences enter ChronoForge's timeline because its pinned
adapter represents upstream observation clocks as normalized timestamps. Other
records are not discarded: analyze them independently or use the complete
original AI export. Local addresses and excluded/unclassified peer values are
kept in `non_peer_context` rather than fed to ChronoForge's peer correlation.
Pseudonyms are scoped to one verified handoff, not literal IP addresses or
authenticated identities. Pseudonymization is not guaranteed anonymization.

## 2. Import in ChronoForge

```sh
chronoforge artifacthog-build chrono-input -o chrono-case --case-id IR-42
sha256sum chrono-case/manifest.json
```

The pinned public interop target is ChronoForge commit
`56dc4aa1dee3b58deffd9c6145cd33f9bea0840e`. Read results with coverage and
source-clock limitations. Review contextual observations and gap indexes
separately. Do not equate cross-host matching pseudonyms with compromise.
Inspect ChronoForge's sealed case and record its manifest digest independently.

## 3. Resolve ChronoForge citations back to original evidence

Copy exact `CF:<event_uid>` values from ChronoForge technical investigation
output (or use the event_uid column in the timeline and prepend CF:).
Create a new UTF-8 request JSON based on the provided template:

```json
{"schema":"artifacthog.chronoforge.review/1","citations":["CF:REPLACE_WITH_64_HEX_EVENT_UID"]}
```

Replace the placeholder. In the analyst workstation:

```sh
artifacthog-desktop chronoforge-review --bridge chrono-input --sha256 "$BRIDGE_SHA256" --case chrono-case --case-sha256 "$CF_MANIFEST_SHA256" --request request.json --output review-001
```

Or choose **Reports → Review ChronoForge citations** in the desktop GUI. The
workflow verifies the independent bridge and case digests, exact case output
inventory, timeline row hash and event UID, bridge path/record and acquisition
reference. `citation-review.json` contains only bound source references and
review status. It confirms reference binding, not interpretation or a finding.
ChronoForge cases generated from another import route, corrected timestamps,
older bridge revisions, unknown or duplicate citations and modified members
are rejected. This is not an automatic import of arbitrary report claims.

Limits: 500,000 scanned rows, 256 MiB reference index, 512 MiB contextual data,
1 GiB verified bridge, 2 GiB verified ChronoForge case and 1,000 selected
citations. Exceeding a cap fails closed; select smaller approved acquisitions.
No upload, origin authenticity guarantee, automatic follow-up collection or
remediation. Review original evidence before a disposition.
