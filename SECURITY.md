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
