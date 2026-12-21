# Adaptive Incident Response (3.32.0)

Adaptive IR is an offline review planner, not an orchestration or remediation engine.
It accepts one default-pseudonymized AI-ready export (3.31 or newer), verifies the
complete derivative hash inventory against an independently recorded SHA-256, and
uses the representative evidence-family matrix to propose focused follow-up.

## Workflow

1. Run the authorized Windows or Linux collector with a bounded acquisition policy.
   Preserve the original archive, collection summary and externally recorded digest.
2. On the analysis workstation, produce an AI-ready export using the trusted Verify
   binary and independently recorded evidence SHA-256. Review privacy and limitations.
3. Independently record the SHA-256 of the resulting AI-ready **SHA256SUMS file**
   at creation/transfer. This is different from the archive and manifest digests.
4. Select a scenario based on the investigation, not an automatic AI classification.
   Choose a new output directory outside evidence:

```bash
artifacthog-desktop-linux-amd64 adaptive-ir --input ai-ready --sha256 RECORDED_SHA256SUMS_DIGEST --scenario cryptomining --output ir-plan
```

Source equivalent from the analyst directory:

```bash
python -m artifacthog_analysis.adaptive_ir --input ai-ready --sha256 RECORDED_SHA256SUMS_DIGEST --scenario custom --families authentication,network_connections --output ir-plan
```

The Windows executable supports the same subcommand. In the desktop Reports tab,
choose **Adaptive IR plan…**, the single AI-ready folder, recorded digest, scenario
and output directory. No active case is required. Collection remains independent.

## Scenarios

| Scenario | Review emphasis |
|---|---|
| general | All representative platform families |
| cryptomining | Processes/CPU, connections, persistence, execution and filesystem metadata |
| ssh-intrusion | Authentication, sessions, accounts, audit and persistence where supported |
| ransomware | Execution, file metadata, audit, persistence and endpoint channels |
| web-compromise | Web/application evidence, filesystem, processes, network |
| container-incident | Linux runtime/application metadata, network, processes and audit |
| lateral-movement | Authentication, sessions, network, execution and audit |
| data-exfiltration | Network, authentication, sessions, web/application and file metadata |
| insider-threat | Identity, authentication, sessions, user activity and audit |
| custom | Analyst-selected, unique platform-supported family IDs |

The planner suggests the corresponding existing/additive collector profile on Linux
and Windows, with Standard as a starting resource policy. Windows container and
custom scenarios suggest General for manual review; container-native collection is
not implemented on Windows. The profile is not a minimal or exhaustive recipe.
No sensitive opt-in is preapproved: application/web log content, command lines,
browser history, native user artifacts, and other optional sources still require
separate authorization and explicit options. Do not select Deep merely because
an incident is serious; review resource budgets and live-endpoint impact.

The new Linux profiles are container-incident (filesystem/application groups),
lateral-movement, data-exfiltration and insider-threat (filesystem/session groups).
Windows adds Lateral-Movement, Data-Exfiltration and Insider-Threat; execution
metadata is additionally selected for lateral movement and insider threat. These
are additive presets, not new content decoders.

## Deliverables

- `adaptive_plan.json`: scenario, source and derivative digest lineage, per-family
  outcomes, review priority, bounded source labels and artifact-ID/SHA-256 references.
- `PLAN_EN.md` and `PLAN_ES.md`: bilingual human-readable review lists.
- `SHA256SUMS`: independently checkable output inventory.

A failed/partial collection suggests checking acquisition and considering an
authorized retry. Skipped/unavailable sources need scope and applicability review.
An empty source warrants retention/window checks, not a negative finding. Sealed
unparsed evidence needs a decoder or manual review before any recollection. Parser
limits warrant parser/scope review. A parsed alternative lowers follow-up priority
but does not demonstrate equivalent coverage. A family not present in the input
matrix requires inventory review rather than being reported absent.

The planner does not inspect content for compromises, execute commands, connect to
endpoints, transfer data, run an AI, or authorize actions. Hashes prove consistency
against the recorded digest, not source authenticity. Plans are derived from
self-reported collector and parser outcomes, not a coverage percentage, a verdict,
or a claim about all enterprise sources. The input must be a single acquisition;
multi-host bundles require individual acquisition planning. Source labels and
references are bounded and minimized; review before sharing any output with AI.
An analyst is responsible for scope, relevance, time window and lawful authorization
for each complementary acquisition. Never overwrite original evidence.
