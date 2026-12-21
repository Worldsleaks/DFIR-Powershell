"""Bounded local Windows EVTX decoding; no messages or command lines exported."""
import argparse
import io
import shutil
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

MAX_XML = 256 * 1024
MAX_RECORDS = 20000
MAX_OUTPUT = 16 * 1024**2
NS = {"e":"http://schemas.microsoft.com/win/2004/08/events/event"}

def text(value, limit=256):
    return "".join(c for c in (value or "")[:limit] if c.isprintable())

def integer(value, maximum=2**63-1):
    try:
        n=int(value,16 if isinstance(value,str) and value.lower().startswith("0x") else 10)
        return n if 0<=n<=maximum else None
    except (ValueError,TypeError):
        return None

def ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError,TypeError):
        return None

def parse_xml(xml):
    # python-evtx emits Unicode XML; forbid DTD/entity declarations before
    # invoking the standard parser. Bound document size independently.
    if not isinstance(xml,str) or len(xml)>MAX_XML or re.search(r"<!\s*(DOCTYPE|ENTITY)\b",xml,re.I):
        raise ValueError("unsafe or oversized EVTX record")
    root=ET.fromstring(xml)
    system=root.find("e:System",NS)
    if system is None:
        raise ValueError("missing EVTX System")
    def field(name):
        return system.findtext("e:"+name,default="",namespaces=NS)
    provider=system.find("e:Provider",NS)
    clock=system.find("e:TimeCreated",NS)
    event_id=integer(field("EventID"),65535)
    record_id=integer(field("EventRecordID"))
    if event_id is None or clock is None or not clock.get("SystemTime"):
        raise ValueError("missing event ID or time")
    fields={"event_id":event_id,"record_id":record_id,"channel":text(field("Channel"),120),
            "provider":text(provider.get("Name") if provider is not None else "",120),
            "level":integer(field("Level"),255)}
    # Strict allowlist. Never emit raw XML, RenderedDescription, usernames,
    # command-line arguments, tokens or passwords.
    selected={"Image":"image","NewProcessName":"image","ParentImage":"parent_image",
              "ParentProcessName":"parent_image","TargetFilename":"target_filename","ProcessName":"process_name",
              "DestinationIp":"remote_address","SourceIp":"local_address",
              "IpAddress":"remote_address","DestinationPort":"remote_port",
              "SourcePort":"local_port","IpPort":"remote_port","LogonType":"logon_type",
              "NewProcessId":"event_pid","ProcessId":"event_pid","ParentProcessId":"event_ppid",
              "Protocol":"protocol","AuthenticationPackageName":"authentication_package","LogonProcessName":"logon_process",
              "Status":"status_code","SubStatus":"substatus_code"}
    for node in root.findall("e:EventData/e:Data",NS):
        name=selected.get(node.get("Name"))
        if not name or name in fields:
            continue
        v=node.text or ""
        if name.endswith("_address"): v=ip(v)
        elif name.endswith("_port"): v=integer(v,65535)
        elif name in {"event_pid","event_ppid","logon_type"}: v=integer(v,2**32-1)
        else: v=text(v,256)
        if v is not None:
            fields[name]=v
            # Explicit source/target fields are different from local/remote
            # snapshots. Do not infer flow direction for arbitrary events.
            directional={"SourceIp":"source_ip","DestinationIp":"destination_ip","SourcePort":"source_port","DestinationPort":"destination_port"}
            if node.get("Name") in directional:fields[directional[node.get("Name")]]=v
            if fields["channel"].lower()=="security" and event_id in (4624,4625):
                if node.get("Name")=="IpAddress":fields["source_ip"]=v
                if node.get("Name")=="IpPort":fields["source_port"]=v
    return {"timestamp":clock.get("SystemTime"),"fields":fields}

def decode_file(path):
    from Evtx.Evtx import Evtx
    parsed=[];omitted=0;limited=False;out_bytes=0
    with Evtx(str(path)) as log:
        for i,record in enumerate(log.records(),1):
            if i>MAX_RECORDS:
                limited=True
                break
            try:
                event=parse_xml(record.xml())
                event["record"]=i
                out_bytes+=len(json.dumps(event,ensure_ascii=True,separators=(",",":")).encode())+1
                if out_bytes>MAX_OUTPUT-1024:
                    limited=True; break
                parsed.append(event)
            except (ValueError,ET.ParseError,UnicodeError,RecursionError,RuntimeError,IndexError):
                omitted+=1
    return {"records":parsed,"omitted":omitted,"limited":limited}

def decode_bytes(data):
    return decode_stream(io.BytesIO(data))

def decode_stream(source):
    # Private temporary copy of the exact verified member, never extract its path.
    with tempfile.TemporaryDirectory(prefix="artifacthog-evtx-") as directory:
        path=Path(directory)/"verified.evtx"
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as out:
            shutil.copyfileobj(source,out,1024**2)
        try:
            worker=([sys.executable,"--internal-evtx-worker"] if getattr(sys,"frozen",False) else
                    [sys.executable,"-m","artifacthog_analysis.evtx"])
            result=subprocess.run(worker+["--worker",str(path)],
                                  stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                  timeout=45,check=False)
        except subprocess.TimeoutExpired as exc:
            raise ValueError("EVTX parser time limit exceeded") from exc
        if result.returncode or len(result.stdout)>MAX_OUTPUT:
            raise ValueError("EVTX decoder unavailable or failed")
        return json.loads(result.stdout)

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker",required=True,type=Path)
    args=parser.parse_args(argv)
    result=decode_file(args.worker)
    encoded=json.dumps(result,ensure_ascii=True,separators=(",",":")).encode()
    if len(encoded)>MAX_OUTPUT:
        raise SystemExit(1)
    sys.stdout.buffer.write(encoded)
    return 0

if __name__=="__main__":
    main()
