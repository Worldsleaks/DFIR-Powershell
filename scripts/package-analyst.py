"""Build the analyst source ZIP without bundling dependencies or test evidence."""
import argparse
import hashlib
from pathlib import Path
import zipfile

FILES = ["README.md","USER_GUIDE.md","CASE_GUIDE.md","GUI_GUIDE.md","MICROSOFT_GUIDE.md","LINUX_REPLAY_GUIDE.md","ARTIFACT_GUIDE.md","AI_READY_GUIDE.md","ENTERPRISE_GUIDE.md","DEEP_FORENSICS_GUIDE.md","ADVANCED_FORENSICS_GUIDE.md","EVIDENCE_QUALITY_GUIDE.md","ADAPTIVE_IR_GUIDE.md","MULTIHOST_GUIDE.md","CHRONOFORGE_GUIDE.md","GOVERNANCE_GUIDE.md","VALIDATION.md","requirements-mcp.txt","requirements-analysis.txt","requirements-desktop.txt","desktop_entry.py","artifacthog_analysis/__init__.py",
         "artifacthog_analysis/evidence.py","artifacthog_analysis/timeline.py",
         "artifacthog_analysis/report.py","artifacthog_analysis/mcp_server.py",
         *["artifacthog_analysis/"+name+".py" for name in ("advanced","evtx","sigma","misp","compare","custody","export","integrations","detections","casework","case_report","report_locale","gui_backend","gui","microsoft","linux_events","linux_replay","artifact_catalog","ai_export","enterprise","native_windows","web_events","derivatives","chronoforge_bridge","ai_review","registry_forensics","windows_native_api","application_events","hypothesis_review","evidence_quality","adaptive_ir","multihost","governance")]]

def package(source,dest):
    dest.mkdir()
    target=dest/"artifacthog-analyst.zip"
    with zipfile.ZipFile(target,"x",compression=zipfile.ZIP_DEFLATED) as z:
        for name in sorted(FILES):
            path=source/name
            if not path.is_file() or path.is_symlink():
                raise ValueError(f"missing or unsafe source: {name}")
            info=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0))
            info.compress_type=zipfile.ZIP_DEFLATED
            info.external_attr=0o100644<<16
            z.writestr(info,path.read_bytes())
    with target.open("rb") as f:
        digest=hashlib.file_digest(f,"sha256").hexdigest()
    (dest/"SHA256SUMS").write_text(f"{digest}  {target.name}\n",encoding="ascii")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path);p.add_argument("destination",type=Path)
    a=p.parse_args();package(a.source,a.destination)
if __name__=="__main__":
    main()
