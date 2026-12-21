"""Offline verified ChronoForge handoff and evidence-reference round trip."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from .adaptive_ir import metadata, assess_bundle
from .ai_export import SCHEMA as AI_SCHEMA, PEER_IP_FIELDS, encoded, digest, write_json
from .derivatives import Derivatives, MAX_TOTAL, seal
from .evidence import safe_output, open_directory_member, open_regular, strict_json
from .multihost import (source_context, chunk_catalog, reference, digest_value,
                       HOST, EXPORT_ID, PRIVACY, CLOCKS, LOCATORS, MAX_ROWS)
from .report import exclusive
from .timeline import timestamp, bounded_lines

SCHEMA = "artifacthog.chronoforge/1"
REVIEW = "artifacthog.chronoforge.review/1"
REF = re.compile(r"AHCF:[a-f0-9]{64}\Z")
CITATION = re.compile(r"CF:[a-f0-9]{64}\Z")
NOTICE = ("Checksum consistency and reference binding only, not original acquisition authenticity "
          "or confirmation of compromise. Contextual records are not occurrence timestamps. No execution or upload.")
CONTEXT_KEYS = ("host", "platform", "export_id", "evidence_sha256", "manifest_sha256",
                "external_digest_compared", "privacy")
MAX_REFERENCES = 256 * 1024**2
MAX_CONTEXT = 512 * 1024**2
MAX_CF_CASE = 2 * 1024**3
MAX_SELECTIONS = 1000
CASE_OUTPUTS = {"timeline.jsonl", "timeline.csv", "correlations.jsonl", "process_links.jsonl",
                "rejected.jsonl", "summary.json", "report.html", "case.sqlite3"}

def ref_id(ref):
    return "AHCF:" + hashlib.sha256(encoded(ref)).hexdigest()

def validate_context(context):
    if (context.get("platform") not in {"Linux", "Windows"} or
        not EXPORT_ID.fullmatch(str(context.get("export_id", ""))) or
        (context.get("host") is not None and not HOST.fullmatch(str(context["host"]))) or
        context.get("privacy") != PRIVACY or type(context.get("external_digest_compared")) is not bool):
        raise ValueError("invalid or nonpseudonymized acquisition context")
    for key in ("evidence_sha256", "manifest_sha256"):
        digest_value(context.get(key))

def clocks(row):
    basis = row.get("time_basis")
    if not isinstance(basis,str) or basis not in CLOCKS:
        raise ValueError("invalid event clock basis; re-export using 3.31 or later")
    stamp, obs = timestamp(row.get("timestamp_utc")), timestamp(row.get("observation_utc"))
    if ((row.get("timestamp_utc") is not None and stamp is None) or
        (row.get("observation_utc") is not None and obs is None)):
        raise ValueError("invalid event timestamp")
    if basis == "source" and (stamp is None or obs is not None):
        raise ValueError("invalid occurrence time")
    if basis in {"collector_end_observation", "collector_observation", "unresolved_source"} and stamp is not None:
        raise ValueError("observation mislabeled as occurrence")
    return basis, stamp, obs

def handoff(source, expected, output):
    bundle = Derivatives(source, expected)
    nested = any("/" in n for n in bundle.chunks())
    if nested:
        _, children = source_context(bundle)
    else:
        children = [({"folder": None}, bundle, metadata(bundle, "00_case_context.json", AI_SCHEMA))]
    for _, child, context in children:
        validate_context(context)
        # Reuse the quality gate: validates coverage/index/gaps and acquisition state.
        assess_bundle(child)
    target = safe_output(output, source)
    target.mkdir(mode=0o700)
    with exclusive(target/"INCOMPLETE") as f:
        f.write("Incomplete ChronoForge handoff.\n")
    sequence = Counter()
    mapping, coverage, acquisitions = [], [], []
    counts, clock_counts = Counter(), Counter()
    total_ref_bytes = total_context_bytes = 0
    export_id = hashlib.sha256(("chronoforge-bridge\0"+bundle.sha).encode()).hexdigest()[:24]
    with exclusive(target/"bridge-references.jsonl") as refs, exclusive(target/"contextual-records.jsonl") as contextual:
        for i, (src, child, context) in enumerate(children,1):
            folder = src["folder"]
            index, chunks = chunk_catalog(child, context)
            # Metadata stays bound to its own acquisition and never masquerades as timeline events.
            meta_files = {}
            source_coverage = metadata(child,"01_collection_coverage.json",AI_SCHEMA,context["export_id"])
            for stem, name in (("coverage","01_collection_coverage.json"),("gaps","03_evidence_gaps.json"),
                               ("clock-index","04_timeline_index.json"),("artifact-index","02_artifact_index.json")):
                fn = f"{stem}_{i:03d}.json"
                data = child.read(name,32*1024**2)
                if stem == "clock-index":
                    clock_index = metadata(child,name,AI_SCHEMA,context["export_id"])
                    if clock_index.get("chunks") != [ {"file":v["file"],"sha256":v["sha256"],"time_index":v["time_index"]}
                                                       for v in chunks.values() if v.get("time_index")]:
                        raise ValueError("clock-index/catalog mismatch")
                with exclusive(target/fn) as out:
                    out.write(data.decode("utf-8"))
                meta_files[stem] = {"file":fn,"source_sha256":child.members[name]}
            coverage.append(meta_files["coverage"])
            acquisitions.append({"acquisition":folder, **{k:context[k] for k in CONTEXT_KEYS},
                                 "inventory_sha256":child.sha, "limited":source_coverage["limited"],
                                 "metadata":meta_files})
            for name, info in sorted(chunks.items()):
                rows = bundle.records((folder+"/" if folder else "")+name)
                header = next(rows)
                if any(header.get(k)!=context.get(k) for k in CONTEXT_KEYS) or header.get("category")!=info["category"]:
                    raise ValueError("chunk/acquisition context mismatch")
                category = "network" if info["category"]=="web" else info["category"]
                filename = None
                out = None
                n = imported = 0
                try:
                    for ordinal, row in enumerate(rows,2):
                        n += 1
                        counts["scanned"] += 1
                        if counts["scanned"] > MAX_ROWS:
                            raise ValueError("bridge row cap exceeded")
                        ref = row["evidence"]
                        item = index.get(ref["artifact_id"])
                        if (item is None or any(ref.get(k)!=item.get(k) for k in ("sha256","name","collection_status"))
                            or row.get("category")!=info["category"] or ref.get("locator") not in LOCATORS):
                            raise ValueError("row/artifact index mismatch")
                        kind = row["record_kind"]
                        if kind in {"event","inventory","web_access"} and not isinstance(row.get("fields"),dict):
                            raise ValueError("invalid record fields")
                        basis, stamp, obs = clocks(row) if kind=="event" else ("inventory_only",None,None)
                        if kind=="event":
                            clock_counts[basis] += 1
                        r = reference(context,folder,name,info["sha256"],ordinal,ref)
                        r.update(manifest_sha256=context["manifest_sha256"], record_kind=kind,
                                 time_basis=basis,timestamp_utc=stamp,observation_utc=obs)
                        rid = ref_id(r)
                        # The pinned ChronoForge adapter recognizes source_timestamp as occurrence.
                        # Keep all other records verbatim in a non-importable file to avoid false chronology.
                        if basis=="source":
                            if out is None:
                                sequence[category]+=1
                                filename=f"{category}_{sequence[category]:04d}.jsonl"
                                out=exclusive(target/filename)
                                out.write(encoded({**header,"category":category,"upstream_export_id":context["export_id"],
                                                   "export_id":export_id}).decode("ascii"))
                            imported += 1
                            counts["events"] += 1
                            scopes=row.get("peer_ip_scopes",{})
                            if not isinstance(scopes,dict) or any(k not in PEER_IP_FIELDS or v not in {"global","non_global","excluded",None} for k,v in scopes.items()):
                                raise ValueError("invalid peer scope")
                            # ChronoForge's importer treats all four address fields as candidate peers.
                            # Only exporter-classified peers are eligible; local/missing/excluded
                            # addresses remain available in the original upstream acquisition.
                            fields={k:v for k,v in row["fields"].items() if k not in {"source_ip","destination_ip","remote_address","local_address"} or scopes.get(k) in {"global","non_global"}}
                            out.write(encoded({**row,"fields":fields,"non_peer_context":{k:v for k,v in row["fields"].items() if k not in fields},"category":category,"event_id":rid,
                                "time_basis":"source_timestamp","upstream_time_basis":basis,"timestamp_utc":stamp,
                                "evidence":{**ref,"evidence_sha256":context["evidence_sha256"],
                                            "upstream_export_id":context["export_id"],"bridge_reference_id":rid}}).decode("ascii"))
                            r.update(bridge_file=filename,bridge_row=imported+1)
                        else:
                            counts["contextual"] += 1
                            if kind!="event":
                                counts["non_event"] += 1
                            payload=encoded({"reference_id":rid,"reference":r,"record":row})
                            total_context_bytes+=len(payload)
                            if total_context_bytes>MAX_CONTEXT:
                                raise ValueError("contextual record budget exceeded")
                            contextual.write(payload.decode("ascii"))
                        payload=encoded({"reference_id":rid,**r})
                        total_ref_bytes+=len(payload)
                        if total_ref_bytes>MAX_REFERENCES:
                            raise ValueError("reference budget exceeded")
                        refs.write(payload.decode("ascii"))
                finally:
                    if out is not None:
                        out.close()
                if n!=info["records"]:
                    raise ValueError("chunk/catalog record count mismatch")
                if filename:
                    mapping.append({"file":filename,"sha256":digest(target/filename),
                        "source_chunk_sha256":info["sha256"],"evidence_sha256":context["evidence_sha256"],
                        "upstream_export_id":context["export_id"],"events":imported})
    summary = {"schema":SCHEMA,"revision":2,"bridge_export_id":export_id,
               "source_inventory_sha256":bundle.sha,"events":counts["events"],"scanned_records":counts["scanned"],
               "non_event_records_omitted":counts["non_event"],"contextual_records_retained":counts["contextual"],
               "event_clock_counts":dict(clock_counts),"chunks":mapping,"coverage":coverage,"acquisitions":acquisitions,
               "limited":not counts["events"] or any(a["limited"] or not a["external_digest_compared"] for a in acquisitions),
               "notice":NOTICE}
    write_json(target/"bridge-index.json",summary)
    write_json(target/"review-request-template.json",{"schema":REVIEW,"citations":["CF:REPLACE_WITH_EVENT_UID"]})
    # Explicit bound below the derivative verifier's cumulative budget.
    if sum(p.stat().st_size for p in target.iterdir())>MAX_TOTAL-4*1024**2:
        raise ValueError("bridge output exceeds verification budget")
    seal(target)
    return summary

def read_case_member(root,name,cap,expected=None,size=None,collect=True):
    h=hashlib.sha256();parts=[];n=0
    with open_directory_member(root,name,cap) as f:
        while block:=f.read(1024**2):
            h.update(block);n+=len(block)
            if n>cap:raise ValueError("ChronoForge member cap exceeded")
            if collect:parts.append(block)
    if (expected is not None and h.hexdigest()!=expected) or (size is not None and n!=size):
        raise ValueError("ChronoForge member checksum mismatch")
    return b"".join(parts) if collect else n

def review(bridge, expected, case, case_sha256, request, output):
    """Resolve selected CF event UIDs against the exact bridge and sealed CF case."""
    bundle=Derivatives(bridge,expected)
    idx=metadata(bundle,"bridge-index.json",SCHEMA)
    if idx.get("revision")!=2:raise ValueError("advanced handoff revision required")
    root=Path(case).absolute()
    from .evidence import is_link
    if not root.is_dir() or is_link(root):raise ValueError("invalid ChronoForge case folder")
    manifest_raw=read_case_member(root,"manifest.json",32*1024**2,digest_value(case_sha256))
    manifest=strict_json(manifest_raw)
    if not isinstance(manifest,dict) or manifest.get("algorithm")!="SHA-256" or not isinstance(manifest.get("outputs"),dict) or set(manifest["outputs"])!=CASE_OUTPUTS:
        raise ValueError("unsupported ChronoForge case manifest")
    if {p.name for p in root.iterdir()}!=CASE_OUTPUTS|{"manifest.json"}:
        raise ValueError("unexpected ChronoForge case entries")
    if not all(isinstance(v,dict) and type(v.get("size_bytes")) is int and 0<=v["size_bytes"]<=MAX_CF_CASE for v in manifest["outputs"].values()):
        raise ValueError("invalid case member size")
    if sum(v["size_bytes"] for v in manifest["outputs"].values())>MAX_CF_CASE:
        raise ValueError("case verification budget exceeded")
    for name,item in sorted(manifest["outputs"].items()):
        # Timeline and summary are checked again on actual use.
        digest_value(item.get("sha256"))
        if name!="timeline.jsonl":
            read_case_member(root,name,MAX_CF_CASE,item["sha256"],item["size_bytes"],False)
    item=manifest["outputs"]["summary.json"]
    summary=strict_json(read_case_member(root,"summary.json",32*1024**2,item["sha256"],item["size_bytes"]))
    if not isinstance(summary,dict) or not isinstance(summary.get("upstream_derivative"),dict) or summary["upstream_derivative"].get("sha256sums")!=bundle.sha:
        raise ValueError("ChronoForge case was not built from this bridge")
    with open_regular(Path(request),cap=256*1024) as f:
        raw=f.read(256*1024+1)
    if len(raw)>256*1024:raise ValueError("request cap exceeded")
    req=strict_json(raw)
    if not isinstance(req,dict) or set(req)!={"schema","citations"} or req["schema"]!=REVIEW or not isinstance(req["citations"],list):
        raise ValueError("invalid citation request")
    wanted=req["citations"]
    if not 1<=len(wanted)<=MAX_SELECTIONS or any(not isinstance(c,str) or not CITATION.fullmatch(c) for c in wanted) or len(set(wanted))!=len(wanted):
        raise ValueError("invalid or duplicate citation")
    wanted=set(wanted); matches={}; h=hashlib.sha256(); size=0; n=0
    with open_directory_member(root,"timeline.jsonl",MAX_CF_CASE) as f:
        for _,raw_line in bounded_lines(f,limit=4*1024**2,total_limit=MAX_CF_CASE):
            h.update(raw_line);size+=len(raw_line);n+=1
            if n>MAX_ROWS:raise ValueError("case event cap exceeded")
            row=strict_json(raw_line)
            if not isinstance(row,dict):raise ValueError("invalid timeline row")
            cid="CF:"+str(row.get("event_uid",""))
            if cid not in wanted:continue
            if cid in matches:raise ValueError("duplicate case citation")
            matches[cid]=row
    item=manifest["outputs"]["timeline.jsonl"]
    if h.hexdigest()!=item["sha256"] or size!=item["size_bytes"] or set(matches)!=wanted:
        raise ValueError("case timeline checksum or citation mismatch")
    wanted_ids={row.get("upstream_event_id") for row in matches.values() if isinstance(row.get("upstream_event_id"),str)}
    if len(wanted_ids)!=len(wanted) or any(not REF.fullmatch(rid) for rid in wanted_ids):
        raise ValueError("case citation lacks unique bridge reference")
    refs={}
    for _,line in bounded_lines(bundle.read("bridge-references.jsonl",MAX_REFERENCES),total_limit=MAX_REFERENCES):
        row=strict_json(line)
        if not isinstance(row,dict):raise ValueError("invalid bridge reference")
        rid=row.get("reference_id")
        if not isinstance(rid,str):raise ValueError("invalid bridge reference")
        if rid not in wanted_ids:continue
        origin={k:v for k,v in row.items() if k not in {"reference_id","bridge_file","bridge_row"}}
        if rid in refs or rid!=ref_id(origin):raise ValueError("bridge reference identity mismatch")
        refs[rid]=row
    if set(refs)!=wanted_ids:raise ValueError("missing bridge reference")
    files=sorted(bundle.chunks())
    logical={name:f"input{i}/{name}" for i,name in enumerate(files,1)}
    # Resolve each selected chunk once; bounded by selection count and chunk size.
    requested={}
    for rid,r in refs.items():
        name,ordinal=r.get("bridge_file"),r.get("bridge_row")
        if not isinstance(name,str) or name not in logical or type(ordinal) is not int or ordinal<2:
            raise ValueError("citation not an imported occurrence")
        rows=requested.setdefault(name,{})
        if ordinal in rows:raise ValueError("duplicate bridge row")
        rows[ordinal]=rid
    selected={}
    for name,rows in requested.items():
        for i,event in enumerate(bundle.records(name),1):
            if i in rows:selected[rows[i]]=event
    result=[]
    for cid,row in sorted(matches.items()):
        r=refs[row["upstream_event_id"]]; name=r.get("bridge_file"); ordinal=r.get("bridge_row")
        if not isinstance(name,str) or name not in logical or type(ordinal) is not int or ordinal<2:
            raise ValueError("citation not an imported occurrence")
        original=selected.get(r["reference_id"])
        prov=row.get("provenance")
        identity={"path":logical[name],"sha256":bundle.members[name],"locator":str(ordinal)}
        if cid!="CF:"+hashlib.sha256(encoded(identity).rstrip(b"\n")).hexdigest():
            raise ValueError("case event identity mismatch")
        if (not isinstance(original,dict) or original.get("event_id")!=r["reference_id"] or
            original.get("time_basis")!="source_timestamp" or original.get("timestamp_utc")!=r["timestamp_utc"] or
            original.get("evidence")!=row.get("upstream_reference") or row.get("upstream_export_id")!=idx["bridge_export_id"] or
            original["evidence"].get("bridge_reference_id")!=r["reference_id"] or
            original["evidence"].get("sha256")!=r["artifact_sha256"] or original["evidence"].get("artifact_id")!=r["artifact_id"] or
            original["evidence"].get("record")!=r["record"] or original["evidence"].get("locator")!=r["locator"] or
            original["evidence"].get("evidence_sha256")!=r["evidence_sha256"] or original["evidence"].get("upstream_export_id")!=r["export_id"] or
            not isinstance(prov,dict) or prov.get("path")!=logical[name] or prov.get("sha256")!=bundle.members[name] or prov.get("locator")!=str(ordinal)
            or row.get("time_semantics")!="occurrence" or row.get("timestamp_utc")!=r["timestamp_utc"]):
            raise ValueError("case citation does not bind to bridge occurrence")
        # No claims, arbitrary report text, or instructions are copied back.
        result.append({"citation_id":cid,"reference":r,"status":"reference_bound_review_required"})
    target=safe_output(output,bridge)
    safe_output(target,case)
    target.mkdir(mode=0o700)
    with exclusive(target/"INCOMPLETE") as f:f.write("Incomplete citation review.\n")
    result_doc={"schema":REVIEW,"bridge_sha256":bundle.sha,"case_manifest_sha256":case_sha256,
        "request_sha256":hashlib.sha256(raw).hexdigest(),"citations":result,"execution_authorized":False,"notice":NOTICE}
    write_json(target/"citation-review.json",result_doc)
    seal(target)
    return result_doc

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",required=True);p.add_argument("--sha256",required=True,help="externally recorded SHA256SUMS digest");p.add_argument("--output",required=True)
    a=p.parse_args(argv)
    try:
        r=handoff(a.input,a.sha256,a.output);print(json.dumps({k:r[k] for k in ("events","contextual_records_retained","limited")}))
        return 0 if r["events"] else 2
    except (ValueError,OSError,UnicodeError,RecursionError):print("Bridge failed; verify source hashes, metadata and incomplete output.");return 1

def review_main(argv=None):
    p=argparse.ArgumentParser(description="Bind ChronoForge CF citations to a verified ArtifactHog bridge")
    for name in ("bridge","sha256","case","case-sha256","request","output"):p.add_argument("--"+name,required=True)
    a=p.parse_args(argv)
    try:
        r=review(a.bridge,a.sha256,a.case,a.case_sha256,a.request,a.output)
        print(json.dumps({"citations":len(r["citations"]),"execution_authorized":False}));return 0
    except (ValueError,OSError,UnicodeError,RecursionError):print("Citation review failed; verify the bridge, case manifest and requested IDs.");return 1

if __name__=="__main__":raise SystemExit(main())
