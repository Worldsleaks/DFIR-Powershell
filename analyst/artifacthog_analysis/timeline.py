"""Normalize selected verified artifacts into an offline, provenance-linked timeline."""
import argparse
import collections
import csv
import datetime as dt
import io
import ipaddress
import json
import re
from .evidence import Evidence, safe_output

MAX_EVENTS = 20000
MAX_CORRELATIONS = 20000
AUDIT = re.compile(r"\bmsg=audit\((\d{1,12})(?:\.(\d{1,6}))?:\d+\)")
AUDIT_TYPE = re.compile(r"\btype=([A-Z0-9_]{1,48})\b")

def timestamp(value):
    if not isinstance(value, str) or len(value) > 80:
        return None
    try:
        x = dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        if x.tzinfo is None:
            return None
        return x.astimezone(dt.timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError):
        return None

def clean(value, size=120):
    return "".join(c for c in str(value or "")[:size] if c.isprintable())

def num(value):
    try:
        n = int(value)
        return n if 0 <= n <= 2**32-1 else None
    except (TypeError, ValueError, OverflowError):
        return None

def addr(value):
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return None

def source_rows(data):
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig", errors="strict"), newline=""))
    for i, row in enumerate(reader, 2):
        yield i, row

def build_timeline(evidence):
    events, warnings, correlations = [], [], []
    observed = {}
    counts = collections.Counter()
    for row in evidence.status:
        state = row.get("Status") or "Unknown"
        counts[state] += 1
        if row.get("Artifact"):
            observed[row["Artifact"]] = timestamp(row.get("EndedUtc"))
    default_time = timestamp(evidence.meta.get("CollectionEndedUtc"))
    if not default_time:
        raise ValueError("acquisition has no valid UTC observation timestamp")

    def add(name, row, kind, event_time=None, fields=None):
        if len(events) >= MAX_EVENTS:
            raise ValueError("event cap reached")
        # No raw messages, command-line arguments, browser contents or account credentials.
        source = {"artifact": name, "record": row, "sha256": evidence.manifest[name][1]}
        event = {"id": f"e{len(events)+1:06d}", "timestamp": event_time or observed.get(name) or default_time,
                 "time_basis": "source" if event_time else "collector_end_observation",
                 "type": kind, "source": source, "fields": fields or {}}
        events.append(event)

    def parse(name, parser):
        if name not in evidence.manifest:
            return
        try:
            data = evidence.read(name)
            parser(name, data)
        except (ValueError, UnicodeError, csv.Error, OSError, json.JSONDecodeError) as e:
            warnings.append({"artifact": name, "reason": type(e).__name__ + ": parser or analysis limit; some records may be omitted"})

    def win_process(name, data):
        for i, row in source_rows(data):
            pid = num(row.get("ProcessId"))
            if pid is not None:
                add(name,i,"process",timestamp(row.get("CreationDate")),{"pid":pid,"ppid":num(row.get("ParentProcessId")),"name":clean(row.get("Name"))})

    def linux_process(name,data):
        for i,line in enumerate(data.splitlines(),1):
            row=json.loads(line)
            if not isinstance(row,dict):
                raise ValueError("invalid process row")
            pid=num(row.get("pid"))
            if pid is not None:
                # /proc start ticks alone cannot establish UTC without clock tick frequency.
                add(name,i,"process",None,{"pid":pid,"ppid":num(row.get("ppid")),"name":clean(row.get("name"))})

    def win_connection(name,data):
        for i,row in source_rows(data):
            add(name,i,"network_connection",timestamp(row.get("CreationTime")),{"pid":num(row.get("OwningProcess")),
                "local_address":addr(row.get("LocalAddress")), "remote_address":addr(row.get("RemoteAddress")),
                "local_port":num(row.get("LocalPort")), "remote_port":num(row.get("RemotePort")), "state":clean(row.get("State"),30)})

    def win_install(name,data):
        for i,row in source_rows(data):
            ts=timestamp(row.get("TimeCreatedUtc"))
            if ts:
                add(name,i,"software_install_event",ts,{"event_id":num(row.get("Id")),"record_id":num(row.get("RecordId"))})

    def text_logs(name,data):
        omitted=0
        for i,line in enumerate(data.decode("utf-8",errors="replace").splitlines(),1):
            first=line.split(maxsplit=1)
            t=timestamp(first[0]) if first else None
            event_type="log_event"
            fields={}
            if name.endswith("audit_audit.log.tail"):
                match=AUDIT.search(line)
                if match:
                    try:
                        seconds=int(match[1]); micros=int((match[2] or "").ljust(6,"0"))
                        t=dt.datetime.fromtimestamp(seconds,dt.timezone.utc).replace(microsecond=micros).isoformat(timespec="microseconds").replace("+00:00","Z")
                        event_type="audit_event"
                        typ=AUDIT_TYPE.search(line)
                        if typ: fields["audit_type"]=typ[1]
                    except (ValueError,OverflowError,OSError):
                        t=None
            if t:
                add(name,i,event_type,t,fields)
            else:
                omitted+=1
        if omitted:
            warnings.append({"artifact":name,"reason":f"{omitted} lines without unambiguous UTC timestamps omitted"})

    parse("System Information/Processes.csv",win_process)
    parse("System Information/Active Connections.csv",win_connection)
    parse("System Information/Recently Installed Software.csv",win_install)
    parse("system/processes.jsonl",linux_process)
    parse("logs/journal.txt",text_logs)
    for name in sorted(evidence.manifest):
        if name.startswith("logs/classic/") and name.endswith(".tail"):
            parse(name,text_logs)

    pids=collections.defaultdict(list)
    for ev in events:
        if ev["type"]=="process":
            pids[ev["fields"]["pid"]].append(ev)
    for ev in events:
        fld=ev["fields"]
        target=fld.get("ppid") if ev["type"]=="process" else fld.get("pid") if ev["type"]=="network_connection" else None
        matched=pids.get(target,[])
        if target and len(matched)==1 and matched[0]["id"]!=ev["id"]:
            if len(correlations)>=MAX_CORRELATIONS:
                warnings.append({"reason":"correlation cap reached"})
                break
            correlations.append({"from":ev["id"],"to":matched[0]["id"],
                "type":"observed_parent_pid" if ev["type"]=="process" else "observed_owning_pid",
                "confidence":"candidate_same_acquisition", "limitation":"PID reuse and collection timing may affect association"})
    events.sort(key=lambda e:(e["timestamp"],e["id"]))
    warnings.append({"reason":"Native EVTX, browser databases, timezone-ambiguous classic logs and Linux socket ownership are not decoded. No absence-of-compromise inference."})
    return {"schema":"artifacthog.timeline/1","platform":evidence.info["platform"],"evidence_sha256":evidence.info["input_sha256"],
            "manifest_sha256":evidence.manifest_digest,"collection_status":evidence.meta.get("Status"),
            "digest_compared":bool(evidence.info.get("digest_compared")),"outcomes":dict(counts),
            "events":events,"correlations":correlations,"warnings":warnings}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence");parser.add_argument("--verifier",required=True)
    parser.add_argument("--sha256");parser.add_argument("--output",required=True)
    args=parser.parse_args(argv)
    try:
        output=safe_output(args.output,args.evidence)
        with Evidence(args.evidence,args.verifier,args.sha256) as evidence:
            result=build_timeline(evidence)
        with output.open("x", encoding="utf-8") as f:
            json.dump(result,f,ensure_ascii=True,indent=2);f.write("\n")
        print(f"Timeline: {len(result['events'])} events, {len(result['correlations'])} candidate correlations")
    except (ValueError,OSError,TimeoutError) as e:
        parser.exit(1,f"Analysis failed: {e}\n")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
