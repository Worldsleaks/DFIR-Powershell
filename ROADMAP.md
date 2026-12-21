# Roadmap

The source suite is a release candidate, not an enterprise certification. Each milestone has independent validation and documented scope.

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

## Next steps

- Native EVTX decoding, Linux socket-to-process attribution with observed-time constraints (snapshot endpoints already normalized), journal structured records, optional trusted timezone policy.
- Representative enterprise lab validation: Windows Server/MDE, systemd/auditd, container scope, restricted users, legacy kernels and native non-amd64 CPUs.
- Independent forensic validation and documented custody procedures, privacy review, reproducibility, dependency lockfiles and security assessment.
- Expand correlation beyond PID observations only after adding validated identity and time semantics.

Candidates are not disk/memory images, completeness guarantees, incident detection engines, or production certifications.
