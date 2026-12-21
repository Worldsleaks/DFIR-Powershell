# Roadmap

The stable suite line is not an enterprise certification; collector and verifier components keep independent candidate versions. Each milestone has independent validation and documented scope.

| Milestone | Implemented source scope |
|---|---|
| 2.2 | Evidence contract, independent verifier, candidate packaging and provenance |
| 2.3 | Quick, Standard and Deep acquisition profiles, both collectors |
| 2.4 | Linux streaming size/duration budgets and signals; Windows cooperative cancellation and soft targets |
| 2.5 | Verified offline normalized timeline and tentative PID correlation |
| 2.6 | Offline HTML, CSV and JSON reports |
| 3.0 candidate | Local stdio MCP server with explicitly approved, read-only case catalog; analyst source distribution |

## 3.0.0-rc.2

Integrity fail-closed, v1 status validation, UTC timestamps, Linux socket snapshots, bounded MCP pagination and report checksums.

## 3.1–3.7 (integrated 3.7.0-rc.1)

| Milestone | Delivered scope |
|---|---|
| 3.1 | Bounded native EVTX parser |
| 3.2 | Opt-in Linux socket owner correlation |
| 3.3 | Restricted offline Sigma evaluator |
| 3.4 | Offline MISP JSON IP enrichment |
| 3.5 | Verified same-host acquisition comparison |
| 3.6 | age encryption and detached Ed25519 manifest signatures |
| 3.7 | Timesketch CSV/JSONL and ECS subset NDJSON |

## 3.8, 3.9 and 3.11 (integrated 3.11.0-rc.1)

| Milestone | Delivered scope |
|---|---|
| 3.8 | Authenticated MISP exact indicator lookup |
| 3.9 | Expanded Sigma subset and ATT&CK tag summaries |
| 3.11 | Google SecOps UDM and VirusTotal/GTI/Mandiant enrichment pivots |

## 3.11.0-rc.2 reliability pass

Strict parsing and evidence reads, conservative Sigma unknown-state handling, explicit collection coverage, API response validation, regression tests and an English operator guide.

## 3.10, 3.12, 3.13 and 3.16 (integrated 3.16.0-rc.1)

| Milestone | Delivered scope |
|---|---|
| 3.10 | SQLite case index, verified atomic ingestion, event queries, local IP/hash IOC registry and review history |
| 3.12 | Bounded candidate shared-IP observations across operator-labelled hosts and registered persistence hash links |
| 3.13 | Eleven conservative evidence-linked persistence/anomaly rules, no automatic malicious verdict |
| 3.16 | Executive/technical HTML, JSON/CSV findings and review history, SHA-256 inventory |

## 3.14 (integrated 3.16.0-rc.2)

Optional local Tk desktop workspace over the existing SQLite case API.
English, Spanish and bilingual individual/case reports with canonical
provenance and independent checksum inventories. No network listener or
new MCP permissions.

## 3.15 and stable suite 3.16.0

Read-only Microsoft Sentinel / Defender XDR pivots with fixed templates and explicit authorization. Native standalone Windows/Linux x64 desktop builds, synthetic forensic campaign and validated release publication gate. Microsoft connectors require authorized staging tenant validation.

## 3.16.1 Linux enterprise maintenance

Structured Linux authentication and proc-executable observations, unresolved clock safeguards, four additional candidate rules, bounded external text replay, volatile-first ordering and faster cross-host candidate expiry. Public synthetic tests and native release campaigns; private organizational logs stay out of GitHub.

## Next steps

- Broader native EVTX test corpus, structured journal records, optional trusted timezone policy, richer Sigma mapping and live import validation against deployed DFIR platforms.
- Staged live Microsoft Sentinel / Defender XDR validation; add templates only with verified telemetry schema and authorization.
- Manual native desktop usability and accessibility validation on representative Windows, Linux and macOS workstations.
- Validate MISP, GTI and Google SecOps integrations with authorized staging tenants, supported account entitlements and representative schemas. Expand validated connectors only as needed.
- Representative enterprise lab validation: Windows Server/MDE, systemd/auditd, container scope, restricted users, legacy kernels and native non-amd64 CPUs.
- Independent forensic validation and documented custody procedures, privacy review, reproducibility, dependency lockfiles and security assessment.
- Expand correlation beyond PID observations only after adding validated identity and time semantics.

Candidates are not disk/memory images, completeness guarantees, exhaustive detection engines, or production certifications.

## 3.16.2 — Independent collection and analysis

- Delivered in this update: catalog and artifact-only collection, desktop navigation/artifact browser, streaming external replay, systemd/cron/container configuration metadata, and mining-name investigative lead.
- 3.16.x next: scalable case indexing, wider benign and production endpoint validation, authorized live provider tests, native Linux architectures beyond x64 and further IOC enrichment.
- Production validation requires approved test hosts and representative organizational datasets; no enterprise certification or live production coverage is claimed.


## 3.16.3–3.18.0 — Source implementation

- [x] Verified streaming and fair source event quotas; expose absent outcomes.
- [x] Recent essential logs in Quick; expanded Linux/Windows collection.
- [x] Structured journal, bounded rotations, CPU tick observations, audit serials.
- [x] Local AI-ready JSONL derivatives, coverage, provenance, pseudonyms, bilingual guidance.
- [x] Native CI / release gates: v3.18.0 published after 22 successful validation/publication jobs.
- [x] 3.19 additive incident profiles and enterprise multihost export (see below).

## 3.19.0 — Enterprise Incident Response

- [x] Additive Linux/Windows incident profiles and custom allowlisted groups.
- [x] Bounded temporary filesystem metadata, failed login history, opt-in known web logs, Windows execution-source availability.
- [x] Verified multihost AI derivatives, shared source-time candidate links and bilingual incident summary.
- [x] Offline SIEM query plans, expanded read-only MCP, native frozen bundle gate.
- [x] Stable v3.19.0 published after 22 successful validation/publication jobs.
- [x] Follow-on milestone: limited native readers, web and audit analysis (see 3.23 below).
- [ ] Independent enterprise VM and staging tenant validation.

## 3.19.1–3.23.0 — Integrated Deep Forensics and AI Review

| Milestone | Implemented scope |
|---|---|
| 3.19.1 | PID identity rechecks, rotation enumeration bounds, derivative integrity and journal reception time semantics |
| 3.20.0 | Limited Prefetch/MFT/USN binary readers, opt-in Prefetch copies, explicit external registry/ESE CSV contracts |
| 3.21.0 | Linux namespaces/runtime hints, capability and seccomp metadata, expanded persistence, rotated HTTP source events and audit serial groups |
| 3.22.0 | Verified ChronoForge 0.4 handoff, pinned public integration test |
| 3.23.0 | Offline evidence-bound AI review, exact citation validation and native release gates |

- [x] Stable v3.23.0 published after all 22 validation/publication jobs passed. Milestones 3.19.1–3.23.0 are integrated in this suite release, not separate tags.
- [ ] Native Amcache/Shimcache/SRUM, compressed Prefetch, sparse USN and complete NTFS; wider ground-truth corpus and approved enterprise/tenant validation.

## 3.23.1–3.27.0 — Integrated Advanced Forensics

| Milestone | Implemented scope |
|---|---|
| 3.23.1 | Explicit log-clock variants, operator context, reception-time correction |
| 3.24.0 | Limited native REGF, Win10 Shimcache; Windows-host ESENT/XPRESS |
| 3.25.0 | Bounded Linux container/service metadata and opt-in known application logs |
| 3.26.0 | Deterministic corpus, expected outcomes and new frozen validation gates |
| 3.27.0 | Typed corroboration against distinct additional review evidence |

- [x] Stable v3.27.0 published after all 22 validation/publication jobs passed (integrated 3.23.1–3.27.0, not separate tags).
- [ ] Wider real-world corpus, alternative registry layouts, compressed checksum variants, cross-platform ESENT/XPRESS, independently authorized enterprise lab/tenant validation.

## 3.27.1–3.31.0 — Evidence Quality & AI Intelligence

Stable v3.31.0 published after all 22 validation/publication jobs passed (integrated milestone, not five separate tags). See [scope and operator guide](analyst/EVIDENCE_QUALITY_GUIDE.md).

| Milestone | Implemented scope |
|---|---|
| 3.27.1 | Resource/metadata integrity and clock hotfixes |
| 3.28.0 | Per-source outcomes, quality matrix, repeat-acquisition comparison |
| 3.29.0 | Windows metadata and selected native LNK header |
| 3.30.0 | Linux enterprise runtime/app metadata and mutation handling |
| 3.31.0 | AI gap/clock indexes, precise citations, bilingual prompts |

Next: complete native JumpList/UserAssist/BAM/DAM and Windows journal acquisition,
approved filesystem ACL/xattr metadata, resumable acquisition with verified
checkpoints;
3.36 enterprise validation, 4.0 stable after measured coverage.

## 3.32.0 — Adaptive Incident Response

Stable [v3.32.0](https://github.com/Worldsleaks/ArtifactHog/releases/tag/v3.32.0) published after 22/22 release jobs passed. See [operator guide](analyst/ADAPTIVE_IR_GUIDE.md). Ten review-only scenarios, a verified evidence-gap planner, additive collector profiles, and bilingual offline plans. Multi-host adaptive planning extends this milestone in 3.33.0.

## 3.33.0 — Multi-Host Forensic Investigation

Stable [v3.33.0](https://github.com/Worldsleaks/ArtifactHog/releases/tag/v3.33.0) published after 22/22 release jobs passed. [Operator guide](analyst/MULTIHOST_GUIDE.md). Verified enterprise-bundle investigation, per-acquisition planning, clock-separated references and conservative pairwise links.

## 3.34.0 — Advanced ChronoForge Integration

Stable [v3.34.0](https://github.com/Worldsleaks/ArtifactHog/releases/tag/v3.34.0) published after 22/22 validation/publication jobs passed. Acquisition-bound handoffs, source-time-only ChronoForge import, contextual record retention and exact verified citation round trip. [Operator guide](analyst/CHRONOFORGE_GUIDE.md).

## 3.35.0 — Forensic Governance

Stable [v3.35.0](https://github.com/Worldsleaks/ArtifactHog/releases/tag/v3.35.0) published after 22/22 validation/publication jobs passed. Independent trust roster, signed custody checkpoints, two-party transfer, separate minimized AI share/private mapping and exact HMAC source citation review. [Operator guide](analyst/GOVERNANCE_GUIDE.md). Next: 3.36 enterprise validation.
