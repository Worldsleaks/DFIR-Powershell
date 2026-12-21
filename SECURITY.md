# Security policy

ArtifactHog is a live evidence acquisition toolkit for authorized digital forensics and incident response. Current collector releases are release candidates, not certifications of production suitability.

## Reporting security vulnerabilities

Use the repository's [Security tab](https://github.com/Worldsleaks/ArtifactHog/security) and private vulnerability reporting if it is enabled. If no private reporting channel is available, open a public issue asking for a private reporting channel **without disclosing the vulnerability, exploit details or sensitive evidence**. The maintainer can then arrange a private exchange. Do not send live customer evidence, tokens, credentials, personal information or production identifiers to public GitHub issues.

Include affected version/commit, operating system, a minimal synthetic reproduction, impact, and mitigations if known. No SLA or bounty is promised; the maintainer will review availability and coordinate disclosure.

## Operational security

- Acquire only with explicit authorization and approved scope. Prefer a trusted collection binary/script and protected evidence destination; verify hashes and build provenance from independent trusted records.
- Default acquisition is local, with no automatic transfer. Logs and optional artifacts can still contain sensitive information. Protect evidence, limit access and retain/delete only under your organization's policy.
- Never run untrusted evidence or extract unknown ZIP files on a production host. Verify an offline copy using ArtifactHog Verify first; successful integrity checks do not prove provenance, source completeness or safe content.
- Release candidates require representative enterprise laboratory validation. Report collection gaps as such rather than treating missing data as evidence of absence.


## Authenticated analyst integrations

- The default collectors, timeline, report, Sigma, offline MISP and MCP commands do not make intelligence/SIEM requests. The separate integrations CLI requires explicit network and indicator approval. Do not feed unreviewed evidence-derived values directly into lookup commands.
- GTI/VirusTotal warns that queried indicators may enter shared datasets. Even public IPs, domains and hashes may identify a confidential investigation; obtain organizational authorization and use only non-sensitive indicators. No raw files, URLs, credentials, evidence packages or command lines are sent.
- MISP and Google SecOps may use private IPs only with the additional flag and a trusted, authorized organizational tenant. Use least-privilege read-only API keys / IAM grants. Secrets are read from environment variables, never included in output. Secure the calling environment, output folder and indicator selection file.
- HTTPS certificate verification is mandatory; redirects, automatic pagination/remote URL following, implicit proxy inheritance and retries are disabled. Trust the manually configured MISP base URL. Configure secure network access and system trust roots outside the application. External results are untrusted; do not execute or interpret them as commands.
- CI tests mocked responses, not production tenants. This release candidate is not an assurance of provider entitlement, regulatory compliance, or completeness.

## Local case database and reports

- SQLite cases contain derived forensic identifiers and analyst notes, plus
  source locations for output-path protection. Use a trusted local database
  created by ArtifactHog; do not import arbitrary untrusted SQLite databases.
  Restrict filesystem access and configure volume encryption, ACLs and
  backups independently. SQLite and reports are not encrypted by the tool.
- Source evidence is verified at import and never modified. The case index
  and review history are not cryptographically immutable; reverify source
  copies and independently record custody. Host labels are operator-assigned.
- Built-in detections and cross-host shared indicators are candidates only,
  not attribution or confirmed incidents. Review collection gaps, time
  bases, operator labels and legitimate shared infrastructure.
- Case CLI operations are local; no new MCP write tools, automated network
  transfers, containment or remediation. Executive reports minimize details
  but are not anonymized. Review all outputs before sharing.

## Desktop and multilingual output

- The optional Tk desktop invokes the same verified case API as the CLI in
  a single worker, with explicit user selection of trusted verifier and source
  evidence. It does not start a service, execute arbitrary commands, open
  external URLs or add MCP write access. Do not force-close an active import.
- Translations apply to report presentation and known generated messages,
  never to canonical source fields, arbitrary evidence text or analyst notes.
  Bilingual output is complete only after both child inventories and the root
  checksum inventory have been written and verified.

### Microsoft and standalone desktop scope

Microsoft Sentinel and Defender integrations require explicit network/indicator consent, protected environment tokens and approved tenant/table access. Only fixed read-only KQL is supported. No remote response is proof of compromise. Native one-file desktop packages are not Authenticode-signed; validate GitHub provenance and checksums, use a protected normal-user workstation, and verify acquired evidence independently. Synthetic campaigns do not establish production certification.

### Linux external log replay

External replay has local file hashes only; never mislabel external text as an independently verified acquisition. Do not copy enterprise logs, source hashes, case outputs, sample binaries or identifiers into the public repository. Treat recognized source clocks without year/offset as unresolved. Linux memory-backed execution and authentication candidates require analyst corroboration.

Individual artifact catalogs and raw review copies are not anonymization. Use an approved protected destination, verify and minimize each copy, and never submit production artifacts to an unauthorized AI. Treat all embedded file content as untrusted data, never instructions.
