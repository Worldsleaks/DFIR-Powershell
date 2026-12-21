"""Offline replay of externally collected Linux text exports; NOT verified acquisition ingestion."""
import argparse
import collections
import hashlib
import json
import io
import os
from pathlib import Path
import sys
from . import __version__
from .evidence import open_regular, safe_output
from .linux_events import auth_line, snapshot_line, candidates, RULES, MAX_LINE, clock_context
from .report import exclusive

MAX_FILES=32
MAX_FILE=64*1024**2
MAX_TOTAL=256*1024**2
MAX_EVENTS=20000
MAX_FINDINGS=2000

def replay(paths,legacy_year=None,legacy_offset=None):
    context=clock_context(legacy_year,legacy_offset)
    if not 1<=len(paths)<=MAX_FILES:raise ValueError("input count out of bounds")
    events=[];sources=[];seen=set();total=0;limited=False
    for raw in paths:
        path=Path(raw).absolute()
        ident=f"source-{len(sources)+1:03d}"
        coverage={"source":ident,"sha256":"","bytes":0,"lines":0,"recognized":0,"unrecognized":0,
                  "unresolved":0,"operator_context":0,"oversized":0,"event_cap_omissions":0}
        digest=hashlib.sha256();first_event=len(events)
        with open_regular(path,cap=MAX_FILE) as raw:
            before=os.fstat(raw.fileno())
            if total+before.st_size>MAX_TOTAL:raise ValueError("external total byte limit reached")
            # Consume each byte exactly once. Oversized lines are drained in
            # bounded chunks and counted as a single original physical line.
            stream=io.BufferedReader(raw,buffer_size=65536)
            def chunk():
                data=stream.readline(MAX_LINE+1)
                coverage["bytes"]+=len(data);digest.update(data)
                if coverage["bytes"]>MAX_FILE or total+coverage["bytes"]>MAX_TOTAL:
                    raise ValueError("external byte limit reached")
                return data
            while True:
                raw_line=chunk()
                if not raw_line:break
                coverage["lines"]+=1
                if len(raw_line)>MAX_LINE:
                    coverage["oversized"]+=1;limited=True
                    while raw_line and not raw_line.endswith(b"\n"):raw_line=chunk()
                    continue
                try:line=raw_line.decode("utf-8").rstrip("\r\n")
                except UnicodeError:
                    coverage["unrecognized"]+=1;limited=True;continue
                parsed=auth_line(line,context) or snapshot_line(line)
                if not parsed:
                    coverage["unrecognized"]+=1;continue
                coverage["recognized"]+=1
                if parsed["timestamp"] is None:coverage["unresolved"]+=1
                if parsed["time_basis"]=="operator_context":coverage["operator_context"]+=1
                if len(events)>=MAX_EVENTS:
                    coverage["event_cap_omissions"]+=1;limited=True;continue
                events.append({"id":f"e{len(events)+1:06d}","type":"log_event","source":{"artifact":ident,"record":coverage["lines"]},**parsed})
            after=os.fstat(raw.fileno())
            if before.st_size!=coverage["bytes"] or before.st_size!=after.st_size or before.st_mtime_ns!=after.st_mtime_ns:
                raise ValueError("external input changed during replay")
        total+=coverage["bytes"];sha=digest.hexdigest()
        if sha in seen:raise ValueError("duplicate external input digest")
        seen.add(sha);coverage["sha256"]=sha
        for event in events[first_event:]:event["source"]["sha256"]=sha
        sources.append(coverage)
    # Only resolved source timestamps participate in temporal rules; sort explicitly.
    events.sort(key=lambda e:(e["timestamp"] is None,e["timestamp"] or "",e["id"]))
    findings=[]
    for rule,refs,details in candidates(events):
        if len(findings)>=MAX_FINDINGS:limited=True;break
        severity,title,recommendation=RULES[rule]
        findings.append({"rule_id":rule,"severity":severity,"title":title,"recommendation":recommendation,
                         "confidence":"candidate","references":refs,"details":details})
    return {"schema":"artifacthog.linux_replay/1","analysis_version":__version__,
            "verified_acquisition":False,"limited":True,"budget_limited":limited,
            "limitation":"External text exports have local content hashes only, not verified acquisition seals, completeness or authenticated timestamps. Unrecognized and unresolved records remain disclosed. Results are investigative leads.",
            "clock_context":{"year":legacy_year,"fixed_offset":legacy_offset,"semantics":"operator supplied; not source clock; excluded from automatic temporal correlation"} if context else None,
            "sources":sources,"counts":dict(collections.Counter(e["fields"]["action"] for e in events)),
            "events":events,"findings":findings}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",action="append",required=True,help="external text file; repeat for ONE host only")
    p.add_argument("--output",required=True)
    p.add_argument("--legacy-year",type=int,help="independently verified year for ALL input records; no automatic rollover")
    p.add_argument("--legacy-offset",help="independently verified fixed UTC offset, e.g. +01:00; use --legacy-offset=-05:00")
    a=p.parse_args(argv)
    try:
        # Keep replay outputs out of source paths; no writes to original files.
        for path in a.input:safe_output(a.output,path)
        result=replay(a.input,a.legacy_year,a.legacy_offset)
        with exclusive(a.output) as f:json.dump(result,f,ensure_ascii=True,indent=2);f.write("\n")
        print(f"External replay: {len(result['events'])} recognized observations; {len(result['findings'])} candidate findings. Unverified input.")
        return 2
    except (OSError,ValueError,TypeError):
        print("External replay failed: invalid input, limits or output path.",file=sys.stderr)
        return 1
if __name__=="__main__":raise SystemExit(main())
