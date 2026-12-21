# Release candidates

ArtifactHog publishes suite release candidates independently of collector versions. The current candidate is **v2.4.0-rc.1** (Windows 2.4.0-rc.1, Linux 2.4.0-rc.1 and Verify 2.2.0-rc.2).

The [release workflow](.github/workflows/release.yml) is manually dispatched on `main` with the release-candidate tag matching the root VERSION file. Pull requests changing the workflow or packaging scripts run the same validation and assembly without publication. All four reusable validation workflows must succeed before packaging. The publisher refuses existing tags, checks distribution hashes, obtains GitHub build provenance, uploads to a draft and only then publishes as prerelease (never latest). A failed upload may leave a draft for maintainer inspection; do not overwrite existing release assets. No acquired evidence is uploaded.

Assets include the Windows script, four Linux collector binaries, six independent verifier binaries, analyst source ZIP (Python modules, guide and optional MCP dependency declaration), SHA256SUMS, release-inventory.json and artifacthog.cdx.json (CycloneDX 1.5). The SBOM enumerates distribution files and Go embedded module/toolchain metadata; it groups the Go runtime and standard library and deliberately excludes the target operating system and external PowerShell/native tools, Python runtime and optional MCP environment dependencies (not bundled in the source ZIP). This is a scoped SBOM, not a vulnerability assessment or a comprehensive system dependency inventory.

Download assets from [Releases](https://github.com/Worldsleaks/ArtifactHog/releases) after a successful publication. Verify the SHA256SUMS listing (for example `sha256sum -c SHA256SUMS` from the asset directory), and independently validate build provenance using an authenticated GitHub CLI:

```sh
gh attestation verify artifacthog-verify-linux-amd64 --repo Worldsleaks/ArtifactHog
```

GitHub attestations establish build provenance, not Authenticode, notarization, forensic authenticity or safe deployment. CI uses hosted runner/toolchain versions that can change; byte-for-byte reproducibility has not been demonstrated. Keep the release and evidence digests distinct. Collector RCs still require representative enterprise environment testing before a stable release.
