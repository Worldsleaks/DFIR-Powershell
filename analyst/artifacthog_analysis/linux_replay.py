"""Offline replay of externally collected Linux text exports; NOT verified acquisition ingestion."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import sys
from . import __version__
from .evidence import open_regular, safe_output
from .linux_events import auth_line, snapshot_line, candidates, RULES, MAX_LINE
from .report import exclusive

MAX_FILES=32
MAX_FILE=16*1024**2
MAX_TOTAL=128*1024**2
MAX_EVENTS=20000
MAX_FINDINGS=2000

def replay(paths):
    if not 1<=len(paths)<=MAX_FILES:raise ValueError("input count out of bounds")
    events=[];sources=[];seen=set();total=0;limited=False
    for raw in paths:
        path=Path(raw).absolute()
        with open_regular(path,cap=MAX_FILE) as f:
            data=f.read(MAX_FILE+1)
        if len(data)>MAX_FILE:raise ValueError("external file byte limit reached")
        total+=len(data)
        if total>MAX_TOTAL:raise ValueError("external total byte limit reached")
        sha=hashlib.sha256(data).hexdigest()
        if sha in seen:raise ValueError("duplicate external input digest")
        seen.add(sha)
        # Stable opaque source labels, not corporate filenames or directory paths.
        ident=f"source-{len(sources)+1:03d}"
        coverage={"source":ident,"sha256":sha,"bytes":len(data),"lines":0,"recognized":0,"unrecognized":0,
                  "unresolved":0,"oversized":0,"event_cap_omissions":0}
        import io
        for line_num,raw_line in enumerate(io.BytesIO(data),1):
            coverage["lines"]+=1
            if len(raw_line)>MAX_LINE:
                coverage["oversized"]+=1;limited=True;continue
            try:line=raw_line.decode("utf-8").rstrip("\r\n")
            except UnicodeError:
                coverage["unrecognized"]+=1;limited=True;continue
            parsed=auth_line(line) or snapshot_line(line)
            if not parsed:
                coverage["unrecognized"]+=1;continue
            coverage["recognized"]+=1
            if parsed["timestamp"] is None:coverage["unresolved"]+=1
            if len(events)>=MAX_EVENTS:
                coverage["event_cap_omissions"]+=1;limited=True;continue
            events.append({"id":f"e{len(events)+1:06d}","type":"log_event","source":{"artifact":ident,"record":line_num,"sha256":sha},**parsed})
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
            "sources":sources,"counts":dict(collections.Counter(e["fields"]["action"] for e in events)),
            "events":events,"findings":findings}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input",action="append",required=True,help="external text file; repeat for ONE host only")
    p.add_argument("--output",required=True)
    a=p.parse_args(argv)
    try:
        # Keep replay outputs out of source paths; no writes to original files.
        for path in a.input:safe_output(a.output,path)
        result=replay(a.input)
        with exclusive(a.output) as f:json.dump(result,f,ensure_ascii=True,indent=2);f.write("\n")
        print(f"External replay: {len(result['events'])} recognized observations; {len(result['findings'])} candidate findings. Unverified input.")
        return 2
    except (OSError,ValueError,TypeError):
        print("External replay failed: invalid input, limits or output path.",file=sys.stderr)
        return 1
if __name__=="__main__":raise SystemExit(main())
