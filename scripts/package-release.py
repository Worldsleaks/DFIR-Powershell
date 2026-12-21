#!/usr/bin/env python3
"""Assemble release downloads from validated CI artifacts (never evidence)."""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import pathlib

GROUPS = {
    "artifacthog-analyst": ["artifacthog-analyst.zip"],
    "artifacthog-windows": ["ArtifactHog.ps1"],
    "artifacthog-linux-binaries": [
        f"artifacthog-linux-{arch}" for arch in ("amd64", "arm64", "ppc64le", "s390x")
    ],
    "artifacthog-verify-binaries": [
        f"artifacthog-verify-{os}-{arch}" + (".exe" if os == "windows" else "")
        for os in ("linux", "windows", "darwin") for arch in ("amd64", "arm64")
    ],
    **{f"artifacthog-desktop-{target}": [f"artifacthog-desktop-{target}" + (".exe" if target.startswith("windows") else ""),
        f"validation-{target}.json", f"desktop-dependencies-{target}.json"]
       for target in ("windows-amd64", "linux-amd64")},
}

def sha256(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def go_components(build_info):
    """Parse Go's embedded module/toolchain metadata without executing a binary."""
    lines = build_info.splitlines()
    toolchain = lines[0].rsplit(": ", 1)[-1] if lines else ""
    if not re.fullmatch(r"go[0-9][A-Za-z0-9.\-]*", toolchain):
        raise ValueError("unrecognized Go toolchain")
    components = [("Go standard library and runtime", toolchain)]
    for line in lines[1:]:
        fields = line.strip().split("\t")
        if fields[0] == "=>":
            raise ValueError("Go module replacement requires SBOM review")
        if fields[0] == "dep":
            if len(fields) < 3 or not fields[1] or not fields[2]:
                raise ValueError("invalid module dependency metadata")
            components.append((fields[1], fields[2]))
    return components

def generate_sbom(dest, tag, commit, records):
    components, dependencies, libraries = [], [], {}
    for record in records:
        name = record["name"]
        ref = "file:" + name
        components.append({
            "type": "application", "bom-ref": ref, "name": name,
            "version": tag[1:],
            "hashes": [{"alg": "SHA-256", "content": record["sha256"]}],
            "properties": [{"name": "artifacthog:version-scope", "value": "suite release"}],
        })
        refs = []
        if name.startswith(("artifacthog-verify-", "artifacthog-linux-")):
            info = subprocess.run(["go", "version", "-m", str(dest / name)],
                                  check=True, capture_output=True, text=True).stdout
            for lib, ver in go_components(info):
                key = (lib, ver)
                if key not in libraries:
                    libref = f"library:{len(libraries) + 1}"
                    libraries[key] = libref
                    components.append({"type": "library", "bom-ref": libref, "name": lib, "version": ver})
                    dependencies.append({"ref": libref, "dependsOn": []})
                refs.append(libraries[key])
        dependencies.append({"ref": ref, "dependsOn": sorted(set(refs))})
    components.sort(key=lambda c: c["bom-ref"])
    dependencies.sort(key=lambda d: d["ref"])
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": "suite", "name": "ArtifactHog", "version": tag[1:]},
            "properties": [
                {"name": "artifacthog:source-commit", "value": commit},
                {"name": "artifacthog:scope", "value": "released files and embedded Go module/toolchain metadata; standard library grouped; external OS/PowerShell and source ZIP Python runtime/dependencies excluded; native desktop build dependency metadata supplied separately (not an exact bundled-component SBOM)"},
            ],
        },
        "components": components,
        "dependencies": [{"ref": "suite", "dependsOn": ["file:" + rec["name"] for rec in records]}] + dependencies,
    }
    (dest / "artifacthog.cdx.json").write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")

def package(source, dest, tag, commit, include_sbom=False):
    if not re.fullmatch(r"v\d+\.\d+\.\d+(?:-rc\.\d+)?", tag):
        raise ValueError("expected suite tag vX.Y.Z or vX.Y.Z-rc.N")
    if not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("expected full Git commit SHA")
    if dest.exists():
        raise ValueError("refusing to overwrite release directory")
    # Verify each package's exact inventory and checksums before copying.
    verified = {}
    for group, names in GROUPS.items():
        directory = source / group
        expected = set(names) | {"SHA256SUMS"}
        if not directory.is_dir() or directory.is_symlink() or {p.name for p in directory.iterdir()} != expected:
            raise ValueError(f"unexpected inventory: {group}")
        if any(not p.is_file() or p.is_symlink() for p in directory.iterdir()):
            raise ValueError(f"nonregular asset: {group}")
        checksums = {}
        for line in (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines():
            match = re.fullmatch(r"([0-9a-fA-F]{64})  ([A-Za-z0-9._-]+)", line)
            if not match or match[2] in checksums:
                raise ValueError(f"malformed or duplicate checksum: {group}")
            checksums[match[2]] = match[1].lower()
        if set(checksums) != set(names):
            raise ValueError(f"checksum inventory mismatch: {group}")
        for name in names:
            digest = sha256(directory / name)
            if digest != checksums[name] or name in verified:
                raise ValueError(f"hash mismatch or duplicate: {name}")
            verified[name] = (directory / name, digest)
    for target in ("windows-amd64", "linux-amd64"):
        if "-rc." in tag:
            continue
        binary = f"artifacthog-desktop-{target}" + (".exe" if target.startswith("windows") else "")
        validation = json.loads(verified[f"validation-{target}.json"][0].read_text(encoding="utf-8"))
        build = json.loads(verified[f"desktop-dependencies-{target}.json"][0].read_text(encoding="utf-8"))
        host = "Windows" if target.startswith("windows") else "Linux"
        if (validation.get("schema") != "artifacthog.validation/1" or validation.get("suite") != tag[1:]
            or validation.get("source_commit") != commit or validation.get("host") != host
            or len(validation.get("scenarios", [])) != 6
            or any(s.get("status") != "pass" for s in validation["scenarios"])
            or validation["scenarios"][-1].get("frozen_evtx_checked") != (host == "Windows")
            or validation["scenarios"][-1].get("binary_sha256") != verified[binary][1]
            or validation["scenarios"][-1].get("artifact_catalog_checked") is not True
            or validation["scenarios"][-1].get("linux_replay_checked") is not True
            or validation["scenarios"][-1].get("enterprise_bundle_checked") is not True
            or validation["scenarios"][-1].get("native_windows_checked") is not True
            or validation["scenarios"][-1].get("chronoforge_bridge_checked") is not True
            or validation["scenarios"][-1].get("ai_review_checked") is not True
            or validation["scenarios"][-1].get("registry_corpus_checked") is not True
            or validation["scenarios"][-1].get("additional_corroboration_checked") is not True
            or validation["scenarios"][-1].get("evidence_quality_checked") is not True
            or validation["scenarios"][-1].get("adaptive_ir_checked") is not True
            or validation["scenarios"][-1].get("multihost_checked") is not True
            or validation["scenarios"][-1].get("chronoforge_advanced_checked") is not True
            or validation["scenarios"][-1].get("governance_checked") is not True
            or validation["scenarios"][-1].get("lnk_header_checked") is not True
            or validation["scenarios"][-1].get("ai_export_checked") is not True
            or build.get("schema") != "artifacthog.desktop-build/1" or build.get("suite") != tag[1:]
            or build.get("source_commit") != commit or build.get("target") != target
            or build.get("binary_sha256") != verified[binary][1]):
            raise ValueError(f"unvalidated native desktop for stable release: {target}")
    dest.mkdir(parents=True)
    records = []
    for name, (source_file, digest) in sorted(verified.items()):
        target = dest / name
        shutil.copyfile(source_file, target)
        if sha256(target) != digest:
            raise ValueError(f"asset changed while copying: {name}")
        records.append({"name": name, "bytes": target.stat().st_size, "sha256": digest})
    # Explicitly scoped distribution inventory; not a dependency SBOM.
    inventory = {
        "release": tag,
        "source_commit": commit,
        "scope": "distributed executable, script and source archive files; not a dependency SBOM",
        "assets": records,
    }
    (dest / "release-inventory.json").write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    if include_sbom:
        generate_sbom(dest, tag, commit, records)
    (dest / "SHA256SUMS").write_text(
        "".join(f"{sha256(p)}  {p.name}\n" for p in sorted(dest.iterdir())),
        encoding="ascii",
    )

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=pathlib.Path)
    parser.add_argument("destination", type=pathlib.Path)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--include-sbom", action="store_true", help="read embedded Go build metadata")
    args = parser.parse_args()
    package(args.source, args.destination, args.tag, args.commit, args.include_sbom)

if __name__ == "__main__":
    main()
