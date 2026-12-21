"""Build a flat, checksum-sealed ChronoForge 0.4-compatible handoff, offline."""
import argparse
import collections
import hashlib
import json
from .derivatives import Derivatives,seal
from .evidence import safe_output
from .ai_export import encoded,digest,write_json
from .report import exclusive
from .timeline import timestamp

NOTICE="Verified derivative inventory, not original acquisition authenticity. Model and analyst must review coverage. No data uploaded."
def handoff(source,expected,output):
    bundle=Derivatives(source,expected)
    target=safe_output(output,source);target.mkdir(mode=0o700)
    with exclusive(target/"INCOMPLETE") as f:f.write("Incomplete ChronoForge handoff.\n")
    sequence=collections.Counter();mapping=[];events=0;skipped=0
    export_id=hashlib.sha256(("chronoforge-bridge\0"+bundle.sha).encode()).hexdigest()[:24]
    for name in bundle.chunks():
        records=bundle.records(name);header=next(records)
        upstream_id=header["export_id"]
        category=header["category"]
        if category=="web":category="network"
        if category not in {"identity","processes","network","authentication","persistence","execution","software","system","indicators"}:raise ValueError("unsupported category")
        sequence[category]+=1;filename=f"{category}_{sequence[category]:04d}.jsonl"
        # Shared scope only across the exporter-produced enterprise bundle. Keep
        # original digest, source ID and per-chunk lineage in header/index.
        context={**header,"category":category,"upstream_export_id":upstream_id,"export_id":export_id}
        with exclusive(target/filename) as out:
            out.write(encoded(context).decode("ascii"))
            for row in records:
                if row["record_kind"]=="web_access":
                    # Compatibility for the 3.19 web inventory-style record.
                    fields=row.get("fields")
                    if not isinstance(fields,dict) or not timestamp(fields.get("timestamp_utc")):skipped+=1;continue
                    ref=row["evidence"]
                    row={**row,"record_kind":"event","event_type":"web_event","timestamp_utc":fields["timestamp_utc"],"time_basis":"source","event_id":ref["artifact_id"]+":"+str(ref["record"])}
                if row["record_kind"]!="event":skipped+=1;continue
                # Preserve native/artifact timestamp semantics, source data and acquisition digest.
                row={**row,"category":category,"evidence":{**row["evidence"],"evidence_sha256":header["evidence_sha256"],"upstream_export_id":upstream_id}}
                out.write(encoded(row).decode("ascii"));events+=1
        mapping.append({"file":filename,"sha256":digest(target/filename),"source_chunk_sha256":bundle.members[name],"evidence_sha256":header["evidence_sha256"],"upstream_export_id":upstream_id})
    context={"schema":"artifacthog.chronoforge/1","source_inventory_sha256":bundle.sha,"events":events,"non_event_records_omitted":skipped,"chunks":mapping,"notice":NOTICE}
    # Carry every source coverage file with safe generated names, not an arbitrary source path.
    coverage=[]
    for name in sorted(bundle.members):
        if name=="01_collection_coverage.json" or name.endswith("/01_collection_coverage.json"):
            file=f"coverage_{len(coverage)+1:03d}.json"
            with exclusive(target/file) as out:out.write(bundle.read(name,32*1024**2).decode("utf-8"))
            coverage.append({"file":file,"source_sha256":bundle.members[name]})
    context["coverage"]=coverage
    write_json(target/"bridge-index.json",context);seal(target);return context

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--input",required=True);p.add_argument("--sha256",required=True,help="externally recorded SHA256SUMS digest");p.add_argument("--output",required=True)
    a=p.parse_args(argv)
    try:r=handoff(a.input,a.sha256,a.output);print(json.dumps({"events":r["events"],"non_event_records_omitted":r["non_event_records_omitted"]}));return 0 if r["events"] else 2
    except (ValueError,OSError,UnicodeError,RecursionError):print("Bridge failed; verify source hashes and review incomplete output.");return 1
if __name__=="__main__":raise SystemExit(main())
