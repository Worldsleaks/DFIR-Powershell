"""Package an exact native standalone binary plus synthetic validation and build metadata."""
import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import shutil
import sys
import tkinter

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target",choices=("windows-amd64","linux-amd64"),required=True)
    parser.add_argument("--binary",required=True,type=Path)
    parser.add_argument("--validation",required=True,type=Path)
    parser.add_argument("--output",required=True,type=Path)
    a=parser.parse_args()
    version=Path("VERSION").read_text().strip()
    expected_host="Windows" if a.target.startswith("windows") else "Linux"
    name="artifacthog-desktop-"+a.target+(".exe" if expected_host=="Windows" else "")
    if a.binary.name!=name or not a.binary.is_file() or a.binary.is_symlink() or platform.system()!=expected_host:
        raise ValueError("unexpected native executable")
    validation=json.loads(a.validation.read_text(encoding="utf-8"))
    if (validation.get("schema")!="artifacthog.validation/1" or validation.get("suite")!=version
        or validation.get("host")!=expected_host or validation.get("source_commit")!=os.environ.get("GITHUB_SHA")
        or len(validation.get("scenarios",[]))!=6 or any(s["status"]!="pass" for s in validation["scenarios"])
        or validation["scenarios"][-1].get("frozen_evtx_checked")!=(expected_host=="Windows")
        or validation["scenarios"][-1].get("binary_sha256")!=digest(a.binary)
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
            or validation["scenarios"][-1].get("ai_export_checked") is not True):
        raise ValueError("native forensic campaign did not pass")
    a.output.mkdir()
    shutil.copyfile(a.binary,a.output/name)
    shutil.copyfile(a.validation,a.output/("validation-"+a.target+".json"))
    package_inventory={
        "schema":"artifacthog.desktop-build/1","suite":version,"target":a.target,
        "source_commit":os.environ.get("GITHUB_SHA"),
        "binary_sha256":digest(a.output/name),"python":platform.python_version(),"tk":str(tkinter.TkVersion),
        "platform":platform.platform(),"scope":"Resolved native build environment; not a precise inventory of files embedded in the binary.",
        "packages":sorted([{"name":d.metadata["Name"],"version":d.version}
                            for d in importlib.metadata.distributions() if d.metadata["Name"]],key=lambda x:x["name"].lower())
    }
    (a.output/("desktop-dependencies-"+a.target+".json")).write_text(json.dumps(package_inventory,indent=2)+"\n",encoding="utf-8")
    (a.output/"SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in sorted(a.output.iterdir())),encoding="ascii")
if __name__=="__main__":main()
