"""Offline Timesketch CSV/JSONL and Elastic ECS-compatible NDJSON subset."""
import json
import hashlib
from .evidence import safe_output
from .report import csv_table,exclusive

def write_exports(timeline,path,evidence_path):
    out=safe_output(path,evidence_path);out.mkdir(mode=0o700)
    def sketch(e):
        return {"datetime":e["timestamp"],"message":e["type"],"timestamp_desc":e["time_basis"],
                "artifacthog_id":e["id"],"artifact":e["source"]["artifact"],"record":e["source"]["record"],
                "artifact_sha256":e["source"]["sha256"],"evidence_sha256":timeline["evidence_sha256"]}
    def ecs(e):
        f=e["fields"];s=e["source"]
        result={"@timestamp":e["timestamp"],"event":{"kind":"event","id":e["id"],"dataset":"artifacthog."+e["type"]},
                "artifacthog":{"time_basis":e["time_basis"],"artifact":s["artifact"],"record":s["record"],"artifact_sha256":s["sha256"],"evidence_sha256":timeline["evidence_sha256"]}}
        if "event_id" in f and f["event_id"] is not None:result["event"]["code"]=str(f["event_id"])
        if f.get("provider"):result["event"]["provider"]=f["provider"]
        if e["type"]=="network_connection":
            # Local/remote are not necessarily source/destination. Keep their true roles.
            result["artifacthog"]["network"]={k:f[k] for k in ("local_address","remote_address","local_port","remote_port","protocol") if f.get(k) is not None}
        if e["type"] in ("process","windows_event","socket_owner"):
            process={k:v for k,v in {"pid":f.get("pid",f.get("event_pid")),"name":f.get("name"),"executable":f.get("image")}.items() if v}
            if process:result["process"]=process
        return result
    # Never export an unresolved authentication timestamp as a historical UTC event.
    timed=[e for e in timeline["events"] if e["time_basis"]!="unresolved_source"]
    headers=("datetime","message","timestamp_desc","artifacthog_id","artifact","record","artifact_sha256","evidence_sha256")
    csv_table(out/"timesketch.csv",headers,([sketch(e)[k] for k in headers] for e in timed))
    for name,fn in (("timesketch.jsonl",sketch),("ecs.ndjson",ecs)):
        with exclusive(out/name) as f:
            for e in timed:f.write(json.dumps(fn(e),ensure_ascii=True)+"\n")
    with exclusive(out/"coverage.json") as f:
        json.dump({**{k:timeline[k] for k in ("schema","analysis_version","analysis_limited","collection_limited","coverage","outcomes","evidence_sha256","warnings")}, "unresolved_source_records_omitted_from_timestamp_exports":len(timeline["events"])-len(timed)},f)
    with exclusive(out/"SHA256SUMS") as f:
        for name in ("timesketch.csv","timesketch.jsonl","ecs.ndjson","coverage.json"):
            with (out/name).open("rb") as stream:digest=hashlib.file_digest(stream,"sha256").hexdigest()
            f.write(f"{digest}  {name}\n")
