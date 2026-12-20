# Contributing to ArtifactHog

Contributions to Windows, Linux, Verify and the shared evidence contract are equally welcome. Please keep contributions focused on a real improvement, bug fix, test or documentation need.

## Workflow

1. Check existing issues and agree on scope for major changes.
2. Create a branch and propose a focused pull request; describe the problem, design, tests, security/privacy impact and known limitations.
3. Add synthetic regression tests. Never use real endpoint/customer data, credentials, browser databases, incident archives or access tokens as fixtures.
4. Update platform guides and the [evidence contract](schemas/README.md) when formats or behavior change.
5. Wait for relevant CI checks before merge; do not bypass failing checks. Release candidates must not be presented as certified production releases.

## Local validation

- Windows: from a Windows analyst development machine, run `./windows/tests/Test-ArtifactHog.ps1` under Windows PowerShell 5.1 and PowerShell 7.
- Linux: `cd linux && go test ./... && go vet ./...`. Run container smoke tests only in isolated, authorized test environments.
- Verify: `cd verify && go test ./... && go vet ./...`.
- Packaging: `python3 -m unittest discover -s scripts -v`.

Avoid adding unnecessary third-party dependencies; don't introduce network egress, credential acquisition, persistence, execution of suspect files or destructive behavior. Treat artifact content and archive paths as untrusted. Keep evidence schemas compatible or explicitly version breaking changes.

A standalone repository license has not yet been selected. Do not assume that public visibility grants unrestricted reuse; contact the maintainer before distributing derivative code. Report vulnerabilities through [SECURITY.md](SECURITY.md).
