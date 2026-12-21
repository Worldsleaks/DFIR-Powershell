"""Local verified artifact inventory and single-file review copies. No upload or redaction."""
import argparse
import json
import os
import shutil
from pathlib import Path, PurePosixPath
from .evidence import Evidence, safe_output, strict_json
from .report import exclusive

NOTICE="Raw forensic evidence may contain personal data, internal identifiers or secrets. Review and minimize before sharing with an approved AI or third party. No automatic transfer or redaction."
CATALOG="artifact-catalog.json"
FORMATS={".json":"json",".jsonl":"jsonl",".csv":"csv",".tsv":"tsv",".txt":"text",".tail":"text",".log":"text",".evtx":"evtx",".gz":"gzip"}
MAX_VIEW=10000

def inventory(e):
    states={r["Artifact"].replace("\\","/"):r["Status"] for r in e.status}
    rows=[]
    for path,(size,sha) in sorted(e.manifest.items()):
        if path==CATALOG:continue
        row={"path":path,"bytes":size,"sha256":sha,"format":FORMATS.get(PurePosixPath(path).suffix.lower(),"binary-or-unknown"),
             "category":path.split("/")[0] if "/" in path else "acquisition","status":states.get(path,"Metadata"),"review_required":True}
        rows.append(row)
    if CATALOG in e.manifest:
        sealed=strict_json(e.read(CATALOG,4*1024**2).decode("utf-8-sig"))
        if not isinstance(sealed,dict) or sealed.get("schema")!="artifacthog.artifact_catalog/1" or sealed.get("platform")!=e.info["platform"] or not isinstance(sealed.get("artifacts"),list):
            raise ValueError("invalid sealed artifact catalog")
        by_path={r["path"]:r for r in rows}
        seen=set()
        for row in sealed["artifacts"]:
            if not isinstance(row,dict) or not isinstance(row.get("path"),str):raise ValueError("invalid catalog row")
            name=row["path"]
            # Previously sealed v1 catalogs classified TSV as unknown; preserve compatibility.
            expected=by_path.get(name,{})
            legacy_tsv=expected.get("format") in {"tsv","gzip"} and row.get("format")=="binary-or-unknown"
            if name in seen or name not in by_path or any(row.get(k)!=expected[k] for k in ("bytes","sha256","status","category","review_required")) or (row.get("format")!=expected["format"] and not legacy_tsv):
                raise ValueError("catalog does not match verified manifest/outcomes")
            seen.add(name)
        if seen!=set(by_path):raise ValueError("catalog is incomplete")
    return {"acquisition_outcomes":[{"path":r["Artifact"].replace("\\","/"),"status":r["Status"],"sealed":r["Artifact"].replace("\\","/") in e.manifest,"started_utc":r["StartedUtc"],"ended_utc":r["EndedUtc"]} for r in e.status], "schema":"artifacthog.artifact_catalog/1","platform":e.info["platform"],"verified":True,
            "digest_compared":bool(e.info.get("digest_compared")),"manifest_sha256":e.manifest_digest,
            "catalog_source":"sealed" if CATALOG in e.manifest else "derived", "notice":NOTICE,
            "total_artifacts":len(rows),"limited":len(rows)>MAX_VIEW,"artifacts":rows[:MAX_VIEW]}

def load_inventory(source,verifier,expected=None):
    with Evidence(source,verifier,expected) as e:return inventory(e)

def review_copy(source,verifier,expected,selected,output,expected_member_sha=None):
    dest=safe_output(output,source)
    with Evidence(source,verifier,expected) as e:
        catalog=inventory(e)
        row=next((x for x in catalog["artifacts"] if x["path"]==selected),None)
        if row is None or (expected_member_sha and row["sha256"]!=expected_member_sha):raise ValueError("selected artifact not verified or changed")
        # A bounded, rehashed single member only, never extract arbitrary ZIP paths.
        ext={"json":".json","jsonl":".jsonl","csv":".csv","tsv":".tsv","text":".txt","evtx":".evtx","gzip":".gz"}.get(row["format"],".bin")
        name="artifact"+ext
        with e.open_verified(selected) as stream:
            dest.mkdir(mode=0o700,parents=False,exist_ok=False)
            fd=os.open(dest/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"wb") as f:shutil.copyfileobj(stream,f,1024**2)
        provenance={"schema":"artifacthog.review_copy/1","notice":NOTICE,"raw_unredacted":True,
                    "filename":name,"artifact":row,"manifest_sha256":e.manifest_digest,
                    "digest_compared":bool(e.info.get("digest_compared"))}
        with exclusive(dest/"provenance.json") as f:json.dump(provenance,f,indent=2,ensure_ascii=True);f.write("\n")
    return {"path":str(dest),"artifact":row}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source");p.add_argument("--verifier",required=True);p.add_argument("--sha256")
    p.add_argument("--select");p.add_argument("--output");p.add_argument("--acknowledge-raw",action="store_true")
    a=p.parse_args(argv)
    try:
        if a.select:
            if not a.output or not a.acknowledge_raw:raise ValueError("explicit raw review acknowledgement and output required")
            print(json.dumps(review_copy(a.source,a.verifier,a.sha256,a.select,a.output),ensure_ascii=True))
        else:
            if a.output:raise ValueError("output only applies to a single selected file")
            print(json.dumps(load_inventory(a.source,a.verifier,a.sha256),ensure_ascii=True,indent=2))
        return 0
    except (ValueError,OSError,TimeoutError,RecursionError):
        print("Catalog operation failed: invalid evidence, limits or output.");return 1
if __name__=="__main__":raise SystemExit(main())
