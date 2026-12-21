"""Conservative, offline persistence and anomaly leads from sealed artifacts."""
import argparse
import csv
from collections import defaultdict, deque
import datetime as dt
import hashlib
import io
import ipaddress
import json
import ntpath
import posixpath
import re
import sys
from . import __version__
from .linux_events import RULES as LINUX_EVENT_RULES, candidates as linux_candidates
from .evidence import AnalysisLimitError, Evidence, HEX, safe_output, strict_json
from .report import exclusive
from .timeline import build_timeline, source_rows, timestamp

RULESET = "artifacthog.local/3"
MAX_FINDINGS = 2000
MAX_RECORDS = 10000
MAX_FILE_HASHES = 5000
# Priorities express suggested investigative urgency, not incident severity.
RULES = {
    "AH-WIN-001": ("medium", "Service installation recorded", "Validate the service against approved change records and inspect the sealed event."),
    "AH-WIN-002": ("medium", "Scheduled task registration or modification recorded", "Validate the task against authorized administration and deployment records."),
    "AH-WIN-003": ("high", "Security audit log cleared", "Confirm authorized log maintenance and obtain independent logging evidence."),
    "AH-WIN-004": ("medium", "Service executable references a temporary location", "Inspect the service configuration and verify the referenced binary independently."),
    "AH-WIN-005": ("medium", "Scheduled task executable references a temporary location", "Review the task configuration and independently verify the executable."),
    "AH-LNX-001": ("high", "Nonempty dynamic-loader preload configuration", "Review the loader configuration using separately authorized evidence; presence alone is not malware."),
    "AH-LNX-002": ("high", "World-writable system persistence file", "Confirm captured permissions and determine whether the configuration is legitimately writable."),
    "AH-LNX-003": ("medium", "Non-root-owned system service or loader file", "Validate ownership against package and deployment policy."),
    "AH-LNX-004": ("medium", "System persistence symlink targets a temporary location", "Review the link and target using approved evidence; do not follow the link during analysis."),
    "AH-XPL-001": ("low", "Process image observed in a temporary location", "Confirm legitimate installers or support tooling before escalation."),
    "AH-WIN-006": ("medium", "Burst of failed Windows logons from one recorded source IP", "Review authentication records, source identity, service health and approved testing."),
    "AH-LNX-009": ("medium", "Known mining tool name in process metadata", "Confirm the exact executable identity and authorization; a name alone is not proof of mining or compromise."),
    **LINUX_EVENT_RULES,
}

def text(value, limit=512):
    return "".join(c for c in value[:limit] if c.isprintable()) if isinstance(value,str) else ""

def temporary_path(value, platform, *, service=False):
    """Recognize only explicit absolute paths; no expansion, execution or filesystem access."""
    if not isinstance(value,str) or not value or len(value)>4096 or any(ord(c)<32 for c in value):
        return False
    candidate=value.strip()
    if platform=="Windows":
        if candidate.startswith('"'):
            end=candidate.find('"',1)
            if end<0:return False
            candidate=candidate[1:end]
        elif service:
            # An unquoted service command may include arguments. Do not guess its executable.
            match=re.fullmatch(r'([A-Za-z]:\\[^"]+?\.exe)(?:\s+.*)?',candidate,re.I)
            if not match or " " in match[1]:return False
            candidate=match[1]
        path=ntpath.normpath(candidate).replace("/","\\").casefold()
        return bool(re.match(r"^[a-z]:\\(?:windows\\temp|temp|users\\[^\\]+\\appdata\\local\\temp)\\",path))
    if not candidate.startswith("/"):return False
    path=posixpath.normpath(candidate)
    return any(path.startswith(prefix+"/") for prefix in ("/tmp","/var/tmp","/dev/shm"))

def valid_ip(value):
    if not isinstance(value,str) or "%" in value:return None
    try:
        ip=ipaddress.ip_address(value)
        if getattr(ip,"ipv4_mapped",None):ip=ip.ipv4_mapped
        if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local:return None
        return str(ip)
    except ValueError:return None

def analyze(evidence, timeline):
    findings=[]; hashes=[]; warnings=[]; coverage={}; limited=False; warning_count=0
    digest=timeline["evidence_sha256"]
    platform=timeline["platform"]
    states={row["Artifact"]:row["Status"] for row in evidence.status}
    def warn(artifact,reason):
        nonlocal limited,warning_count
        limited=True;warning_count+=1
        if len(warnings)<100:warnings.append({"artifact":artifact,"reason":reason})
    def add(rule,refs,details):
        if len(findings)>=MAX_FINDINGS:
            warn("","finding limit reached");return
        severity,title,recommendation=RULES[rule]
        # Include the exact provenance but no raw service command, task arguments or log message.
        ident=hashlib.sha256(json.dumps([digest,__version__,RULESET,rule,refs],sort_keys=True,separators=(",",":")).encode()).hexdigest()
        findings.append({"finding_id":ident,"rule_id":rule,"severity":severity,"title":title,
                         "confidence":"candidate","evidence_sha256":digest,"analysis_version":__version__,
                         "references":refs,"details":details,"recommendation":recommendation})
    def src(name,record):
        return {"artifact":name,"record":record,"sha256":evidence.manifest[name][1]}
    def read(name, parser):
        if name not in evidence.manifest:
            coverage[name]={"status":"not_collected","collection_status":states.get(name,"Unknown"),"records":0}
            if states.get(name)!="NoData":warn(name,"detection input unavailable; related rules cannot be fully evaluated")
            return
        before=warning_count; row={"status":"parsed","records":0,"collection_status":states.get(name,"Unknown")}
        coverage[name]=row
        try:data=evidence.read(name)
        except AnalysisLimitError:
            warn(name,"artifact or total parsing byte limit reached");row["status"]="limited";return
        # EvidenceIntegrityError propagates from read. Parser errors are coverage limitations.
        try:
            row["records"],omitted=parser(name,data)
            if omitted:warn(name,f"{omitted} malformed or unprocessed records")
        except (ValueError,TypeError,UnicodeError,RecursionError,OverflowError, csv.Error):
            warn(name,"invalid artifact structure")
        if warning_count>before:row["status"]="limited"

    def services(name,data):
        n=bad=0
        for record,row in source_rows(data,("Name","PathName")):
            if n>=MAX_RECORDS:return n,bad+1
            n+=1
            if row is None or not row["Name"]:bad+=1;continue
            if temporary_path(row["PathName"],"Windows",service=True):
                add("AH-WIN-004",[src(name,record)],{"service":text(row["Name"],128)})
        return n,bad

    def tasks(name,data):
        records=strict_json(data.decode("utf-8-sig"))
        if isinstance(records,dict):records=[records]
        if not isinstance(records,list):raise ValueError("invalid task list")
        bad=max(0,len(records)-MAX_RECORDS)
        for i,row in enumerate(records[:MAX_RECORDS],1):
            if not isinstance(row,dict) or not isinstance(row.get("TaskName"),str):bad+=1;continue
            actions=row.get("Actions")
            if isinstance(actions,dict):actions=[actions]
            if not isinstance(actions,list):bad+=1;continue
            if len(actions)>100:bad+=1
            for j,action in enumerate(actions[:100],1):
                if not isinstance(action,dict):bad+=1;continue
                if temporary_path(action.get("Execute"),"Windows"):
                    ref={**src(name,i),"action":j}
                    add("AH-WIN-005",[ref],{"task":text(row["TaskName"],128)})
        return min(len(records),MAX_RECORDS),bad

    def persistence(name,data):
        n=bad=0
        for i,line in enumerate(io.BytesIO(data),1):
            if n>=MAX_RECORDS:return n,bad+1
            n+=1
            try:
                row=strict_json(line)
                if not isinstance(row,dict):raise ValueError()
                path=row.get("path");mode=row.get("mode")
                if not isinstance(path,str) or len(path)>4096 or not path.startswith("/") or posixpath.normpath(path)!=path or not isinstance(mode,str) or len(mode)<10:
                    raise ValueError()
                if any(ord(c)<32 for c in path):raise ValueError()
                uid=row.get("uid");size=row.get("size")
                regular=mode.startswith("-") and bool(re.fullmatch(r"[-rwxstST]{10}",mode))
                # Go FileMode prefixes a symlink with L; regular files start with '-'.
                system=any(path==p or path.startswith(p+"/") for p in ("/etc/systemd/system","/usr/lib/systemd/system","/lib/systemd/system","/etc/systemd/user","/usr/lib/systemd/user","/lib/systemd/user","/run/systemd/system","/run/systemd/transient","/etc/containers/systemd","/usr/share/containers/systemd","/etc/docker/daemon.json","/etc/init.d","/etc/rc.d/init.d","/etc/rc.local","/etc/ld.so.preload"))
                cron=any(path==p or path.startswith(p+"/") for p in ("/etc/crontab","/etc/anacrontab","/etc/cron.d","/etc/cron.hourly","/etc/cron.daily","/etc/cron.weekly","/etc/cron.monthly"))
                ref=src(name,i);detail={"path":text(path)}
                if path=="/etc/ld.so.preload" and regular and type(size) is int and size>0:add("AH-LNX-001",[ref],detail)
                if (system or cron) and regular and mode[-2]=="w":add("AH-LNX-002",[ref],detail)
                if system and regular and type(uid) is int and uid>0:add("AH-LNX-003",[ref],detail)
                target=row.get("symlink_target")
                if (system or cron) and mode.startswith("L") and isinstance(target,str) and target:
                    # Resolve relative link lexically only, never on disk.
                    if temporary_path(posixpath.join(posixpath.dirname(path),target),"Linux"):add("AH-LNX-004",[ref],detail)
                sha=row.get("sha256")
                if (system or cron) and regular and isinstance(sha,str) and HEX.fullmatch(sha):
                    if len(hashes)>=MAX_FILE_HASHES:warn(name,"persistence hash observation limit reached")
                    else:hashes.append({"kind":"sha256","value":sha.lower(),"role":"persistence_file_hash","source":ref,"path":text(path)})
            except (ValueError,TypeError,UnicodeError,RecursionError):
                bad+=1
        return n,bad

    if platform=="Windows":
        read("System Information/Services.csv",services)
        read("System Information/Scheduled Tasks.json",tasks)
    elif platform=="Linux":
        read("persistence/system-files.jsonl",persistence)
    else:raise ValueError("unknown platform")

    coverage["normalized_timeline"]={"status":"limited" if timeline["analysis_limited"] else "parsed",
                                     "records":len(timeline["events"])}
    if platform=="Windows":
        channels=sorted({e["fields"].get("channel","").casefold() for e in timeline["events"] if e["type"]=="windows_event"})
        coverage["windows_event_rules"]={"status":"parsed" if "security" in channels and "system" in channels else "limited",
                                         "channels_observed":channels}
        if "security" not in channels or "system" not in channels:
            warn("","Security or System channel without normalized events; Windows event rules have incomplete coverage")
    if platform=="Linux":
        for rule,refs,detail in linux_candidates(timeline["events"]):
            if len(findings)>=MAX_FINDINGS:
                warn("","finding limit reached");break
            add(rule,refs,detail)
    failed=defaultdict(deque);reported=set()
    for ev in timeline["events"]:
        fields=ev["fields"];ref={**ev["source"],"event_id":ev["id"]}
        if ev["type"]=="process" and temporary_path(fields.get("image"),platform):
            add("AH-XPL-001",[ref],{"timestamp":ev["timestamp"],"time_basis":ev["time_basis"]})
        if platform=="Linux" and ev["type"]=="process":
            # Use explicit name or executable basename only. No shell expansion,
            # argument search, remote reputation, or assertion of mining activity.
            name=fields.get("name") or ""
            image=fields.get("image") or ""
            basename=posixpath.basename(image.removesuffix(" (deleted)"))
            if {name.casefold(),basename.casefold()} & {"xmrig","xmrig-proxy","cpuminer","minerd","xmr-stak"}:
                add("AH-LNX-009",[ref],{"timestamp":ev["timestamp"],"time_basis":ev["time_basis"]})
        if platform!="Windows" or ev["type"]!="windows_event":continue
        channel=fields.get("channel","").casefold();provider=fields.get("provider","").casefold();eid=fields.get("event_id")
        security=channel=="security" and provider=="microsoft-windows-security-auditing"
        detail={"timestamp":ev["timestamp"],"time_basis":ev["time_basis"],"event_code":eid}
        if (channel=="system" and provider=="service control manager" and eid==7045) or (security and eid==4697):
            add("AH-WIN-001",[ref],detail)
        if security and eid in (4698,4702):
            add("AH-WIN-002",[ref],detail)
        if channel=="security" and provider=="microsoft-windows-eventlog" and eid==1102:
            add("AH-WIN-003",[ref],detail)
        if security and eid==4625 and ev["time_basis"]=="source":
            ip=valid_ip(fields.get("source_ip"))
            ts=timestamp(ev["timestamp"])
            if not ip or not ts:continue
            clock=dt.datetime.fromisoformat(ts.replace("Z","+00:00"))
            bucket=failed[ip]
            while bucket and (clock-bucket[0][0]).total_seconds()>600:bucket.popleft()
            if len(bucket)<5:bucket.append((clock,ref))
            if len(bucket)==5 and ip not in reported:
                reported.add(ip)
                add("AH-WIN-006",[x[1] for x in bucket],{**detail,"source_ip":ip,"threshold":5,"window_seconds":600})
    return {"schema":"artifacthog.detections/1","ruleset":RULESET,"analysis_version":__version__,
            "evidence_sha256":digest,"findings":findings,"file_hash_observations":hashes,"coverage":coverage,"warnings":warnings,
            "limited":limited or timeline["analysis_limited"] or timeline.get("collection_limited",False),
            "limitation":"Rule matches are investigative candidates; no baseline, malware verdict, exhaustive persistence inventory or attribution."}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence");p.add_argument("--verifier",required=True);p.add_argument("--sha256");p.add_argument("--output",required=True)
    a=p.parse_args(argv)
    try:
        out=safe_output(a.output,a.evidence)
        with Evidence(a.evidence,a.verifier,a.sha256) as evidence:
            result=analyze(evidence,build_timeline(evidence))
        with exclusive(out) as f:json.dump(result,f,ensure_ascii=True,indent=2);f.write("\n")
        return 2 if result["limited"] else 0
    except (ValueError,OSError,TimeoutError,RecursionError) as exc:
        print("Detection operation failed: "+type(exc).__name__,file=sys.stderr);return 1
if __name__=="__main__":raise SystemExit(main())
