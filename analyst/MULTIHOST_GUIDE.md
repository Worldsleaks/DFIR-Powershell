# Multi-Host Forensic Investigation (3.33.0)

This local, offline analyst workflow extends Adaptive IR to an incident involving
multiple independently verified acquisitions. The Windows and Linux collection
tools are unchanged. No remote collection, executable commands, uploads, AI calls,
remediation, or automatic verdicts are authorized.

## Workflow

1. Preserve each collection and its independently recorded acquisition SHA-256.
   Create an approved enterprise case manifest using the [Enterprise IR guide](ENTERPRISE_GUIDE.md).
   Use consistent operator labels for repeated acquisitions from one host. Distinct
   labels do not establish independently authenticated endpoint identity.
2. On the analysis workstation, create the pseudonymized enterprise AI bundle:

```bash
artifacthog-desktop-linux-amd64 enterprise bundle --manifest approved.json --verifier ./artifacthog-verify-linux-amd64 --output enterprise-ai
```

A completed bundle may return exit status 2 when source coverage is limited.
Independently record the SHA-256 of its **outer SHA256SUMS file** when the bundle
is created or transferred. Preserve original evidence and its separately recorded
digests. The hash of the checksum inventory is not the archive hash.

3. Select an investigation scenario and a new output directory outside evidence:

```bash
artifacthog-desktop-linux-amd64 multihost --input enterprise-ai --sha256 RECORDED_OUTER_SHA256SUMS_DIGEST --scenario lateral-movement --window-seconds 1800 --output investigation
```

The Windows executable uses the same arguments; the source invocation is
`python -m artifacthog_analysis.multihost` from the analyst directory.
In the GUI use Reports → Multi-host investigation… and select the enterprise
folder, recorded digest, scenario and time window. The ten-scenario single-source
planner remains available separately; multi-host uses its nine built-in scenarios
(custom platform families are selected per acquisition in the single-source
planner). The window ranges from 1 to 86,400 seconds.

## Output and provenance

| File | Purpose |
|---|---|
| 00_investigation.json | Verified derivative lineage, distinct host labels, acquisition counts, limits and candidate counts |
| 01_acquisition_plans.json | Adaptive review and coverage/clock counts for each acquisition, grouped by host label |
| 02_candidate_links.json | Exact pseudonym candidate pairs and evidence references |
| 03_timeline.jsonl | Bounded minimized event reference index; source time first, other clock bases separate |
| host_pairs.csv | Representative candidate counts per host pair |
| INVESTIGATION_EN.md / INVESTIGATION_ES.md | Human-readable English and Spanish review guidance |
| SHA256SUMS | Output inventory; record its digest independently |

Each candidate reference carries the acquisition, original evidence SHA-256,
artifact ID, artifact SHA-256, locator when supported, original record, derivative
chunk name, chunk SHA-256 and one-based chunk line. Resolve the reference against
the preserved enterprise bundle and original evidence; the minimized timeline
index is not a replacement for the independently usable full AI chunks.

## Relationship semantics

- **Shared peer IP, source time:** exact pseudonym equality in selected peer
  fields on two distinct host labels, within the operator-selected time window.
  The 3.33 exporter adds coarse global/non-global/excluded scope, without
  revealing the address itself. Unspecified, loopback, link-local, multicast,
  reserved and broadcast addresses are excluded. Both global and non-global
  peer candidates may be useful; they are not proof of direction, actual traffic
  between hosts, common attacker, exfiltration or lateral movement.
- **Shared file content hash, inventory:** exact hash pseudonym equality from
  bounded Linux persistence file inventory on two distinct host labels.
  The reference is a content-hash inventory observation, not a process hash,
  an execution claim or chronological correlation.
- Observation, journal reception, artifact and provider aggregate clocks are
  separately reported; no window matching against them. No guessed year, offset,
  or skew corrections. Identical original artifact bytes across host labels are
  excluded as independent corroboration. Repeated acquisitions from one host
  remain separate but do not produce cross-host links with itself.

This is a representative set of pairwise candidates, not an exhaustive graph.
For each peer token and host pair, retain the closest witnessed match against
the latest retained observation per other host; for hashes, a representative
first inventory witness per host. Do not infer transitive edges or threat severity
from counts. NAT, proxies, shared services, replicated files and clock skew can
explain matches. A missing candidate does not establish absence of activity.

## Limits and compatibility

2–10 acquisitions and at least two distinct operator host labels; up to 1 GiB
of verified derivative files (existing derivative limits), a 500,000-row scan
cap (fail closed), 50,000 retained observations per kind distributed equally
by acquisition, and 2,000 candidate links. Disclosed omissions/overlap and input
coverage limitations must be considered; no incomplete output may be shared.
Requires an enterprise bundle with 3.31+ evidence-gap metadata. Older bundles
without the new peer-scope metadata can still be planned and indexed; peer IP
correlation is withheld for those observations. Re-export from verified originals
using 3.33 when peer matching is required. Do not merge unrelated independently
pseudonymized exports: their keys and labels are not comparable.

The outer and nested hash inventories and acquisition/record identities are
cross-checked; hashes establish consistency against the recorded digest, not
authenticity. Review privacy before sharing outputs with approved AI. Never
publish organizational logs, real host mappings or raw evidence.
