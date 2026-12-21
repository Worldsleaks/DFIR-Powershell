# Validated suite releases

The current validated stable suite is **v3.35.0** (Windows 2.9.0-rc.1, Linux 2.10.0-rc.1, Verify 2.2.0-rc.4, Analyst 3.35.0). All 22 release validation/publication jobs passed, including native Windows/Linux governance share/citation return, signed custody checkpoint and independent reviewer/anchor controls, in addition to prior forensic regressions. All 21 release assets were uploaded. [Release workflow run](https://github.com/Worldsleaks/ArtifactHog/actions/runs/50803371721). Component release candidates preserve independent validation scope.

The [release workflow](.github/workflows/release.yml) validates pull requests without publication. A VERSION change on main triggers the same gate and publishes a release only after successful native collector, verifier, analyst and desktop/campaign jobs. A maintainer can also dispatch the workflow on main with the exact VERSION tag. The publisher refuses existing tags, checks distribution hashes, obtains GitHub build provenance, uploads to a draft and only then publishes (latest for a stable version, prerelease for RC). A failed upload may leave a draft for maintainer inspection; do not overwrite existing release assets. No acquired evidence is uploaded.

Assets: Windows collector script; four Linux collector binaries; six independent verifier binaries; analyst source ZIP; native Windows and Linux x64 standalone desktop binaries including Python/Tk/EVTX; per-platform synthetic validation and build-dependency JSON; SHA256SUMS; release-inventory.json; scoped CycloneDX 1.5 SBOM. The latter enumerates released files and Go embedded modules/toolchain; desktop dependency JSON lists resolved build inputs separately, not an exact bundled-file SBOM. External OS and source ZIP optional dependencies are excluded. This is not a vulnerability assessment.

See [forensic validation](analyst/VALIDATION.md) for campaign ground truth and limitations. The desktop builds require a graphical session and separate trusted Verify binary; Linux uses Ubuntu 22.04/glibc 2.35 build baseline, not universal ABI compatibility. Neither desktop is code-signed for OS trust.

Download from [Releases](https://github.com/Worldsleaks/ArtifactHog/releases) once published. Verify SHA-256 and build provenance:

```sh
sha256sum -c SHA256SUMS
gh attestation verify artifacthog-desktop-linux-amd64 --repo Worldsleaks/ArtifactHog
```

GitHub attestations establish build provenance, not forensic authenticity, Authenticode, notarization or safe deployment. CI pins Actions to reviewed commit SHAs; hosted runner/toolchain and transitive dependencies can change. Byte-for-byte reproducibility has not been demonstrated. Keep release and evidence digests distinct. Staging tenant validation and representative enterprise deployment remain necessary.

The frozen native campaign must also check the standalone artifact inventory and single-file review-copy command; no production evidence may appear in release assets.

The frozen campaign also checks AI-ready JSONL chunking, privacy exclusions, original evidence references and derivative checksums.
