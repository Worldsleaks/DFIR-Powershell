"""Normalize selected verified artifacts into an offline, provenance-linked timeline."""
import argparse
import collections
import csv
import datetime as dt
import io
import gzip
import ipaddress
import json
import re
from .evidence import Evidence, EvidenceIntegrityError, AnalysisLimitError, safe_output, strict_json, MAX_STREAM_TOTAL
from . import __version__
from .linux_events import auth_line, split_log_clock, MAX_LINE
from .web_events import parse_web_access, WEB_ACCESS, WEB_ROTATION
from .application_events import APP_NAME,parse_application

MAX_EVENTS = 20000
MAX_CORRELATIONS = 20000
AUDIT = re.compile(r"\bmsg=audit\((\d{1,12})(?:\.(\d{1,6}))?:(\d{1,20})\)")
AUDIT_TYPE = re.compile(r"\btype=([A-Z0-9_]{1,48})\b")
AUDIT_NUMERIC=re.compile(r"(?:^|\s)(pid|ppid|uid|euid|gid|auid|syscall)=([0-9]{1,10})(?=\s|$)")
AUDIT_EXE=re.compile(r'(?:^|\s)exe="(/[^"\r\n]{1,250})"(?=\s|$)')
AUDIT_NODE=re.compile(r"(?:^|\s)node=([A-Za-z0-9_.:-]{1,128})(?=\s|$)")
AUDIT_SUCCESS=re.compile(r"(?:^|\s)success=(yes|no)(?=\s|$)")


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

def num(value, maximum=2**32-1):
    if type(value) is int:
        n = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value):
        n = int(value)
    else:
        return None
    return n if 0 <= n <= maximum else None

def uint64(value):
    v = str(value)
    return v if re.fullmatch(r"0|[1-9][0-9]{0,19}",v) and int(v)<2**64 else None

def addr(value):
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return None

def proc_endpoint(value, width, byteorder):
    address, separator, port = value.partition(":")
    if not separator or len(address)!=width or len(port)!=4 or not re.fullmatch(r"[0-9A-Fa-f]+",address+port):
        raise ValueError("invalid procfs endpoint")
    # Linux displays IPv4 and each IPv6 32-bit word in the capture host's byte order.
    raw=b"".join(int(address[i:i+8],16).to_bytes(4,byteorder) for i in range(0,width,8))
    return str(ipaddress.ip_address(raw)),int(port,16)

def bounded_lines(stream, limit=1024**2, total_limit=512*1024**2):
    """Stop parsing an oversized physical record without allocating the rest."""
    if isinstance(stream,bytes): stream=io.BytesIO(stream)
    i=0; total=0
    while True:
        line=stream.readline(limit+1)
        if not line: return
        i+=1;total+=len(line)
        if total>total_limit: raise AnalysisLimitError("decoded bytes exceed limit")
        if len(line)>limit: raise AnalysisLimitError("physical record exceeds line cap")
        yield i,line

def source_rows(data, required):
    reader = csv.DictReader((line.decode("utf-8-sig" if i==1 else "utf-8", errors="strict") for i,line in bounded_lines(data, 1024**2)))
    header = reader.fieldnames or []
    if len(set(header)) != len(header) or not set(required).issubset(header):
        raise ValueError("invalid CSV header")
    for i, row in enumerate(reader, 2):
        yield i, None if None in row or any(v is None for v in row.values()) else row

def build_timeline(evidence, *, event_sink=None, event_budget=None):
    events, warnings, correlations = [], [], []
    limited=False
    coverage={}
    observed = {}
    counts = collections.Counter()
    states = {}
    for row in evidence.status:
        state = row.get("Status") or "Unknown"
        counts[state] += 1
        if row.get("Artifact"):
            name=row["Artifact"].replace("\\","/")
            observed[name] = timestamp(row.get("EndedUtc"))
            states[name] = state
            coverage[name] = {"events":0,"status":"not_parsed" if name in evidence.manifest else "not_collected","collection_status":state}
    collection_limited = evidence.meta.get("Status") == "Partial" or bool(counts["Partial"] or counts["Failed"] or counts["Unavailable"])
    default_time = timestamp(evidence.meta.get("CollectionEndedUtc"))
    if not default_time:
        raise ValueError("acquisition has no valid UTC observation timestamp")

    ceiling=MAX_EVENTS if event_budget is None else event_budget
    if type(ceiling) is not int or not 1<=ceiling<=500000: raise ValueError("invalid event budget")
    source_limit=ceiling
    event_count=0
    remaining_sources=0
    def add(name, row, kind, event_time=None, fields=None, time_basis=None):
        nonlocal event_count
        if event_count >= min(ceiling,source_limit):
            raise AnalysisLimitError("event cap reached")
        # No raw messages, command-line arguments, browser contents or account credentials.
        source = {"artifact": name, "record": row, "sha256": evidence.manifest[name][1]}
        event = {"id": f"e{event_count+1:06d}", "timestamp": event_time or observed.get(name) or default_time,
                 "time_basis": time_basis or ("source" if event_time else "collector_end_observation"),
                 "type": kind, "source": source, "fields": fields or {}}
        if event_sink is None: events.append(event)
        else: event_sink(event)
        event_count+=1

    def parse(name, parser):
        nonlocal limited, source_limit, remaining_sources
        if name not in evidence.manifest:
            if name in states:
                coverage[name] = {"events":0,"status":"not_collected","collection_status":states[name]}
            return
        before=event_count
        # Distribute the remaining budget across sources; unused quota carries forward.
        # With enough events, every present source gets at least one slot.
        share=max(1,(ceiling-before)//max(1,remaining_sources))
        source_limit=before+share
        remaining_sources-=1
        warning_count=len(warnings)
        coverage[name]={"events":0,"status":"parsed","collection_status":states.get(name,"Unknown")}
        try:
            # Integrity errors deliberately propagate; only policy limits and parser
            # failures may produce a partial timeline.
            # Reserve small-source byte capacity even if an earlier member is large.
            byte_cap=max(0,MAX_STREAM_TOTAL-evidence.stream_total-remaining_sources*4*1024**2)
            with evidence.open_verified(name,cap=byte_cap) as stream:
                try:
                    parser(name, stream)
                except EvidenceIntegrityError:
                    raise
                except (ValueError, UnicodeError, csv.Error, RecursionError, OSError, EOFError):
                    warnings.append({"artifact": name, "reason": "parser or analysis limit; some records may be omitted"})
        except AnalysisLimitError:
            warnings.append({"artifact":name,"reason":"analysis byte budget exceeded"})
        coverage[name]["events"]=event_count-before
        if len(warnings)>warning_count:
            coverage[name]["status"]="limited"
            limited=True

    def win_process(name, data):
        omitted = 0
        for i, row in source_rows(data, ("ProcessId",)):
            pid = num(row.get("ProcessId")) if row else None
            if pid is None:
                omitted += 1
                continue
            add(name,i,"process",timestamp(row.get("CreationDate")),{"pid":pid,"ppid":num(row.get("ParentProcessId")),"name":clean(row.get("Name")),"image":clean(row.get("ExecutablePath"),256)})
        if omitted:
            warnings.append({"artifact":name,"reason":f"{omitted} invalid process records omitted"})

    def linux_process(name,data):
        omitted=0
        for i,line in bounded_lines(data):
            try:
                row=strict_json(line)
                if not isinstance(row,dict) or num(row.get("pid")) is None:
                    raise ValueError("invalid process row")
            except (ValueError,UnicodeError,RecursionError):
                omitted+=1
                continue
            # /proc start ticks alone cannot establish UTC without clock tick frequency.
            fields={"pid":num(row["pid"]),"ppid":num(row.get("ppid")),"name":clean(row.get("name")),"image":clean(row.get("executable"),256),"start_ticks":uint64(row.get("start_ticks_since_boot")),"user_cpu_ticks":uint64(row.get("user_cpu_ticks")),"system_cpu_ticks":uint64(row.get("system_cpu_ticks"))}
            if row.get("executable_deleted") is True:fields["executable_deleted"]=True
            for k,prefix in (("net_namespace","net"),("mount_namespace","mnt"),("pid_namespace","pid")):
                v=row.get(k)
                if isinstance(v,str) and re.fullmatch(prefix+r":\[[0-9]{1,20}\]",v):fields[k]=v
            hint=row.get("runtime_hint")
            if hint in ("kubernetes","podman","docker","containerd","cri-o","lxc","unknown"):fields["runtime_hint"]=hint
            for k in ("no_new_privs","seccomp"):
                v=num(row.get(k),2)
                if v is not None:fields[k]=v
            cap=row.get("cap_eff")
            if isinstance(cap,str) and re.fullmatch(r"[0-9a-fA-F]{1,16}",cap):fields["cap_eff"]=cap.lower()
            add(name,i,"process",None,fields)
        if omitted:
            warnings.append({"artifact":name,"reason":f"{omitted} invalid process records omitted"})

    def win_connection(name,data):
        omitted=0
        for i,row in source_rows(data, ("OwningProcess","LocalAddress","RemoteAddress","LocalPort","RemotePort")):
            if not row:
                omitted+=1
                continue
            fields={"pid":num(row.get("OwningProcess")),
                "local_address":addr(row.get("LocalAddress")), "remote_address":addr(row.get("RemoteAddress")),
                "local_port":num(row.get("LocalPort"),65535), "remote_port":num(row.get("RemotePort"),65535)}
            if any(v is None for v in fields.values()):
                omitted+=1
                continue
            fields["state"]=clean(row.get("State"),30)
            add(name,i,"network_connection",timestamp(row.get("CreationTime")),fields)
        if omitted:
            warnings.append({"artifact":name,"reason":f"{omitted} invalid connection records omitted"})

    def win_udp(name,data):
        omitted=0
        for i,row in source_rows(data,("OwningProcess","LocalAddress","LocalPort")):
            if not row: omitted+=1;continue
            pid=num(row.get("OwningProcess"));local=addr(row.get("LocalAddress"));port=num(row.get("LocalPort"),65535)
            if pid is None or local is None or port is None: omitted+=1;continue
            add(name,i,"network_connection",timestamp(row.get("CreationTime")),{"protocol":"udp","pid":pid,"local_address":local,"local_port":port,"remote_address":None,"remote_port":None,"state":"endpoint"})
        if omitted:warnings.append({"artifact":name,"reason":f"{omitted} invalid UDP endpoints omitted"})

    def linux_cpu(name,data):
        omitted=0
        for i,line in bounded_lines(data):
            try:
                row=strict_json(line)
                pid=num(row.get("pid")); start=uint64(row.get("start_ticks_since_boot"))
                user=uint64(row.get("user_ticks_delta")); system=uint64(row.get("system_ticks_delta"))
                elapsed=num(row.get("sample_elapsed_ms"),2**63-1); clock=timestamp(row.get("observed_utc"))
                if not pid or start is None or user is None or system is None or not elapsed or not clock:raise ValueError()
            except (ValueError,AttributeError,UnicodeError,RecursionError):omitted+=1;continue
            add(name,i,"process_cpu",clock,{"pid":pid,"start_ticks":start,"user_ticks_delta":user,"system_ticks_delta":system,"sample_elapsed_ms":elapsed},"collector_observation")
        if omitted:warnings.append({"artifact":name,"reason":f"{omitted} CPU observations omitted"})

    def journal_json(name,data):
        omitted=0
        for i,line in bounded_lines(data):
            try:
                row=strict_json(line)
                micro=uint64(row.get("__REALTIME_TIMESTAMP"))
                if micro is None:raise ValueError()
                sec,us=divmod(int(micro),1000000)
                ts=dt.datetime.fromtimestamp(sec,dt.timezone.utc).replace(microsecond=us).isoformat(timespec="microseconds").replace("+00:00","Z")
                fields={}
                boot=row.get("_BOOT_ID")
                if isinstance(boot,str) and re.fullmatch(r"[a-fA-F0-9]{32}",boot):fields["boot_id"]=boot.lower()
                pid=num(row.get("_PID"))
                if pid is not None:fields["pid"]=pid
                program=row.get("SYSLOG_IDENTIFIER") or row.get("_COMM")
                message=row.get("MESSAGE")
                if isinstance(program,str) and re.fullmatch(r"sshd(?:-session)?|sudo|passwd|chpasswd",program) and isinstance(message,str) and len(message)<=MAX_LINE:
                    proc=program+(f"[{pid}]" if pid else "")
                    auth=auth_line(f"{ts} journal {proc}: {message}")
                    if auth: fields.update(auth["fields"])
                unit=row.get("_SYSTEMD_UNIT")
                if isinstance(unit,str) and re.fullmatch(r"[A-Za-z0-9_.@:-]{1,160}",unit):fields["unit"]=unit
                if isinstance(program,str) and re.fullmatch(r"[A-Za-z0-9_.@:-]{1,80}",program):fields["program"]=program
            except (ValueError,AttributeError,UnicodeError,RecursionError,OverflowError,OSError):omitted+=1;continue
            add(name,i,"log_event",ts,fields,"journal_reception")
        if omitted:warnings.append({"artifact":name,"reason":f"{omitted} malformed journal records omitted"})

    def rotated_log(name,data):
        if name.endswith(".gz"):
            with gzip.GzipFile(fileobj=data,mode="rb") as decoded:text_logs(name,decoded)
        else:text_logs(name,data)

    def win_install(name,data):
        omitted=0
        for i,row in source_rows(data, ("TimeCreatedUtc","Id","RecordId")):
            ts=timestamp(row.get("TimeCreatedUtc")) if row else None
            eid=num(row.get("Id")) if row else None
            rid=num(row.get("RecordId"),2**63-1) if row else None
            if ts and eid is not None and rid is not None:
                add(name,i,"software_install_event",ts,{"event_id":eid,"record_id":rid})
            else:
                omitted+=1
        if omitted:
            warnings.append({"artifact":name,"reason":f"{omitted} invalid installation records omitted"})

    def text_logs(name,data):
        omitted=0;unresolved=0;oversized=0
        # Parse bounded lines without allocating a second copy of the entire log.
        for i,raw in bounded_lines(data,total_limit=128*1024**2):
            if len(raw)>MAX_LINE:
                oversized+=1;continue
            line=raw.decode("utf-8",errors="replace").rstrip("\r\n")
            first=line.split(maxsplit=1)
            clock=split_log_clock(line)
            t=clock[0] if clock else timestamp(first[0]) if first else None
            event_type="log_event"
            fields={}
            if "audit_audit.log" in name:
                match=AUDIT.search(line)
                if match:
                    try:
                        seconds=int(match[1]); micros=int((match[2] or "").ljust(6,"0"))
                        t=dt.datetime.fromtimestamp(seconds,dt.timezone.utc).replace(microsecond=micros).isoformat(timespec="microseconds").replace("+00:00","Z")
                        event_type="audit_event"
                        fields["audit_serial"]=match[3]
                        typ=AUDIT_TYPE.search(line)
                        if typ: fields["audit_type"]=typ[1]
                        # Never capture EXECVE args, PROCTITLE, raw messages or credentials.
                        if typ and typ[1] in {"SYSCALL","USER_AUTH","USER_LOGIN","USER_START","USER_END","CRED_ACQ","CRED_DISP","SERVICE_START","SERVICE_STOP","AVC"}:
                            for key,value in AUDIT_NUMERIC.findall(line):fields[key]=num(value)
                            exe=AUDIT_EXE.search(line)
                            if exe:fields["image"]=clean(exe[1],256)
                            ok=AUDIT_SUCCESS.search(line)
                            if ok:fields["success"]=ok[1]
                        node=AUDIT_NODE.search(line)
                        if node:fields["audit_node"]=node[1]
                    except (ValueError,OverflowError,OSError):
                        t=None
            else:
                auth=auth_line(line)
                if auth:
                    if auth["timestamp"] is None:unresolved+=1
                    add(name,i,event_type,auth["timestamp"],auth["fields"],"journal_reception" if name=="logs/journal.txt" and auth["timestamp"] else auth["time_basis"])
                    continue
            if t:
                add(name,i,event_type,t,fields,"journal_reception" if name=="logs/journal.txt" else None)
            else:
                omitted+=1
        if omitted:
            warnings.append({"artifact":name,"reason":f"{omitted} lines without unambiguous UTC timestamps omitted"})
        if unresolved:
            warnings.append({"artifact":name,"reason":f"{unresolved} recognized authentication records retained with unresolved source time"})
        if oversized:
            warnings.append({"artifact":name,"reason":f"{oversized} oversized log lines omitted"})

    scope=evidence.meta.get("ObservedScope")
    namespace=scope.get("net") if isinstance(scope,dict) else None
    if not isinstance(namespace,str) or not re.fullmatch(r"net:\[[0-9]{1,20}\]",namespace): namespace=None

    def linux_socket(name,data):
        arch=evidence.meta.get("Architecture")
        byteorder={"amd64":"little","arm64":"little","ppc64le":"little","s390x":"big"}.get(arch)
        if not byteorder:
            warnings.append({"artifact":name,"reason":"unknown capture architecture; endpoint byte order not inferred"})
            return
        width=32 if name.endswith("6.txt") else 8
        protocol="tcp" if "proc-tcp" in name else "udp"
        omitted=0
        for i,line in bounded_lines(data):
            parts=line.split()
            if i==1 and b"local_address" in parts:
                continue
            if not parts:
                continue
            try:
                if len(parts)<4 or not re.fullmatch(rb"[0-9A-Fa-f]{2}",parts[3]):
                    raise ValueError("bad socket row")
                local,lp=proc_endpoint(parts[1].decode("ascii"),width,byteorder)
                remote,rp=proc_endpoint(parts[2].decode("ascii"),width,byteorder)
                state=parts[3].decode("ascii").upper()
            except (ValueError,UnicodeError):
                omitted+=1
                continue
            # Snapshot from this acquisition's network namespace. No PID inferred.
            add(name,i,"network_connection",None,{"protocol":protocol,"address_family":"IPv6" if width==32 else "IPv4",
                "local_address":local,"local_port":lp,"remote_address":remote,"remote_port":rp,
                "state_code":state,"pid":None,"inode":uint64(parts[9].decode("ascii",errors="replace")) if len(parts)>9 else None,"net_namespace":namespace})
        if omitted:
            warnings.append({"artifact":name,"reason":f"{omitted} malformed socket rows omitted"})

    def socket_owners(name,data):
        for i,line in bounded_lines(data):
            try:
                row=strict_json(line)
                if not isinstance(row,dict): raise ValueError()
                pid=num(row.get("pid")); inode=uint64(row.get("inode")); start=uint64(row.get("start_ticks_since_boot"))
                if not pid or not inode or inode=="0" or start is None or not namespace or row.get("net_namespace")!=namespace:
                    raise ValueError()
                add(name,i,"socket_owner",None,{"pid":pid,"inode":inode,"start_ticks":start,"net_namespace":namespace})
            except AnalysisLimitError:
                raise
            except (ValueError,UnicodeError,RecursionError):
                warnings.append({"artifact":name,"reason":"invalid or different namespace socket owner omitted"})
                if len(warnings)>100: raise AnalysisLimitError("warning limit")
    def windows_events(name,data):
        from .evtx import decode_stream
        decoded=decode_stream(data)
        omitted=decoded["omitted"]
        for record in decoded["records"]:
            ts=timestamp(record["timestamp"])
            if not ts: omitted+=1; continue
            add(name,record["record"],"windows_event",ts,record["fields"])
        if omitted or decoded["limited"]:
            warnings.append({"artifact":name,"reason":"EVTX has omitted records or reached decoder limit"})
    def web_logs(name,data):
        omitted=0
        def consume(stream):
            nonlocal omitted
            for i,line in bounded_lines(stream,total_limit=128*1024**2):
                row=parse_web_access(line)
                if row is None:omitted+=1;continue
                stamp=row.pop("timestamp_utc")
                add(name,i,"web_event",stamp,row)
        if name.endswith(".gz"):
            with gzip.GzipFile(fileobj=data,mode="rb") as decoded:consume(decoded)
        else:consume(data)
        if omitted:warnings.append({"artifact":name,"reason":f"{omitted} unsupported or malformed access records omitted"})
    def application_logs(name,data):
        omitted=0
        def consume(stream):
            nonlocal omitted
            for i,line in bounded_lines(stream,total_limit=128*1024**2):
                result=parse_application(name,line)
                if not result:omitted+=1;continue
                stamp,fields=result
                add(name,i,"application_log",stamp,fields)
        if name.endswith(".gz"):
            with gzip.GzipFile(fileobj=data,mode="rb") as decoded:consume(decoded)
        else:consume(data)
        if omitted:warnings.append({"artifact":name,"reason":f"{omitted} application records without supported explicit time omitted"})
    def windows_prefetch(name,data):
        from .native_windows import prefetch
        omitted=0
        for row,error in prefetch(data):
            if error:omitted+=1;continue
            add(name,row["record"],row["event_type"],row["timestamp"],row["fields"],row["time_basis"])
        if omitted:warnings.append({"artifact":name,"reason":f"{omitted} unsupported/unset Prefetch observations"})
    def native_artifact(name,data):
        from .native_windows import parse as parse_native
        kind={"Native Windows/Amcache.hve":"amcache","Native Windows/Shimcache.bin":"shimcache-blob","Native Windows/SRUDB.dat":"srum"}[name]
        omitted=0
        for row,error in parse_native(data,kind):
            if error:omitted+=1;continue
            add(name,row["record"],row["event_type"],row["timestamp"],row["fields"],row["time_basis"])
        if omitted:warnings.append({"artifact":name,"reason":f"{omitted} unsupported native records omitted"})
    if evidence.info["platform"] == "Windows":
        plan=[("System Information/Processes.csv",win_process),
              ("System Information/Active Connections.csv",win_connection),("System Information/UDP Endpoints.csv",win_udp)]
        evtx_names=sorted((n for n in evidence.manifest if n.startswith("Event Viewer/") and n.count("/")==1 and n.lower().endswith(".evtx")),
                          key=lambda n: (not n.lower().endswith("/security.evtx"),n))
        plan.extend((name,windows_events) for name in evtx_names[:32])
        plan.append(("System Information/Recently Installed Software.csv",win_install))
        pf_names=sorted(n for n in evidence.manifest if re.fullmatch(r"Native Windows/Prefetch/[A-Za-z0-9._-]{1,200}\.pf",n,re.I))
        plan.extend((name,windows_prefetch) for name in pf_names[:64])
        plan.extend((name,native_artifact) for name in ("Native Windows/Amcache.hve","Native Windows/Shimcache.bin","Native Windows/SRUDB.dat"))
        if len(pf_names)>64:limited=True;warnings.append({"reason":"Prefetch source cap reached"})
        if len(evtx_names)>32:
            limited=True
            warnings.append({"reason":"EVTX channel cap reached"})
    else:
        plan=[("system/processes.jsonl",linux_process)]
        plan.extend((name,linux_socket) for name in ("network/proc-tcp.txt","network/proc-tcp6.txt","network/proc-udp.txt","network/proc-udp6.txt"))
        plan.extend([("network/socket-owners.jsonl",socket_owners),("logs/classic/auth.log.tail",text_logs),("logs/classic/secure.tail",text_logs),("logs/classic/audit_audit.log.tail",text_logs),("logs/journal.jsonl",journal_json),("logs/journal.txt",text_logs),("system/process-cpu.jsonl",linux_cpu)])
        plan.extend(("logs/classic/"+basename+".tail",text_logs) for basename in ("syslog","messages","kern.log","cron","daemon.log","dpkg.log","yum.log","dnf.log","zypp_history","apk.log"))
        rotations=sorted(n for n in evidence.manifest if re.fullmatch(r"logs/rotated/(?:auth\.log|secure|audit_audit\.log|syslog|messages|kern\.log|cron|daemon\.log|dpkg\.log|yum\.log|dnf\.log|zypp_history|apk\.log)(?:\.[1-9][0-9]{0,2}|[-.][0-9]{8})(?:\.gz)?",n))
        plan.extend((name,rotated_log) for name in rotations[:100])
        web_names=sorted(n for n in evidence.manifest if n in WEB_ACCESS or WEB_ROTATION.fullmatch(n))
        plan.extend((name,web_logs) for name in web_names[:24])
        app_names=sorted(n for n in evidence.manifest if APP_NAME.fullmatch(n))
        plan.extend((name,application_logs) for name in app_names[:96])
        if len(app_names)>96:limited=True;warnings.append({"reason":"application log source cap reached"})
        if len(web_names)>24:limited=True;warnings.append({"reason":"web access source cap reached"})
        if len(rotations)>100:
            limited=True; warnings.append({"reason":"rotated log source cap reached"})
    remaining_sources=sum(name in evidence.manifest for name,_ in plan)
    for name,parser in plan:
        parse(name,parser)
    pids=collections.defaultdict(list)
    for ev in events:
        if ev["type"]=="process":
            pids[ev["fields"]["pid"]].append(ev)
    for ev in events:
        fld=ev["fields"]
        target=fld.get("ppid") if ev["type"]=="process" else fld.get("pid") if ev["type"]=="network_connection" else None
        matched=pids.get(target,[])
        if target and len(matched)==1 and matched[0]["id"]!=ev["id"]:
            # A process created after a known child/connection creation cannot
            # establish ownership of that earlier event (PID reuse).
            parent=matched[0]
            if ev["time_basis"]==parent["time_basis"]=="source" and parent["timestamp"]>ev["timestamp"]:
                continue
            if len(correlations)>=MAX_CORRELATIONS:
                limited=True
                warnings.append({"reason":"correlation cap reached"})
                break
            correlations.append({"from":ev["id"],"to":matched[0]["id"],
                "type":"observed_parent_pid" if ev["type"]=="process" else "observed_owning_pid",
                "confidence":"candidate_same_acquisition", "limitation":"PID reuse and collection timing may affect association"})
    owners=collections.defaultdict(list)
    for ev in events:
        if ev["type"]=="socket_owner":
            f=ev["fields"]; owners[(f["net_namespace"],f["inode"])].append(ev)
    def link(a,b,kind):
        nonlocal limited
        if len(correlations)>=MAX_CORRELATIONS:
            limited=True
            return False
        correlations.append({"from":a["id"],"to":b["id"],"type":kind,
            "confidence":"candidate_same_acquisition","limitation":"Non-atomic same-namespace snapshot; inode or PID reuse may affect association"})
        return True
    for ev in events:
        f=ev["fields"]
        if ev["type"]=="network_connection" and f.get("net_namespace") and f.get("inode") not in (None,"0"):
            for owner in owners[(f["net_namespace"],f["inode"])]:
                if not link(ev,owner,"observed_socket_inode"): break
        if ev["type"]=="socket_owner":
            matches=pids.get(f["pid"],[])
            if len(matches)==1 and matches[0]["fields"].get("start_ticks")==f["start_ticks"]:
                link(ev,matches[0],"observed_pid_start_ticks")
        if len(correlations)>=MAX_CORRELATIONS:
            limited=True
            warnings.append({"reason":"correlation cap reached"})
            break
    audit_groups={}
    for ev in events:
        f=ev["fields"]
        if ev["type"]!="audit_event" or not f.get("audit_serial") or ev["time_basis"]!="source":continue
        key=(ev["source"]["artifact"],f.get("audit_node"),f["audit_serial"],ev["timestamp"])
        first=audit_groups.setdefault(key,ev["id"])
        if first==ev["id"]:continue
        if len(correlations)>=MAX_CORRELATIONS:limited=True;break
        correlations.append({"from":ev["id"],"to":first,"type":"same_audit_serial_record_group","confidence":"candidate_same_acquisition","limitation":"Same source, node, serial and timestamp; not a causal or cross-host association."})
    events.sort(key=lambda e:(e["timestamp"],e["id"]))
    warnings.append({"reason":"Browser databases and unrecognized classic logs are not decoded; recognized ambiguous authentication times are observation placeholders only. EVTX and socket ownership are bounded subsets. No absence-of-compromise inference."})
    return {"schema":"artifacthog.timeline/1","analysis_version":__version__,"analysis_limited":limited,"collection_limited":collection_limited,"coverage":coverage,"platform":evidence.info["platform"],"evidence_sha256":evidence.info["input_sha256"],
            "manifest_sha256":evidence.manifest_digest,"collection_status":evidence.meta.get("Status"),
            "digest_compared":bool(evidence.info.get("digest_compared")),"status_validated":evidence.info.get("status_validated") is True,"outcomes":dict(counts),
            "event_count":event_count,"events":events,"correlations":correlations,"warnings":warnings}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence");parser.add_argument("--verifier",required=True)
    parser.add_argument("--sha256");parser.add_argument("--output",required=True)
    args=parser.parse_args(argv)
    try:
        output=safe_output(args.output,args.evidence)
        with Evidence(args.evidence,args.verifier,args.sha256) as evidence:
            result=build_timeline(evidence)
        import os
        fd=os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(result,f,ensure_ascii=True,indent=2);f.write("\n")
        print(f"Timeline: {len(result['events'])} events, {len(result['correlations'])} candidate correlations")
    except (ValueError,OSError,TimeoutError) as e:
        parser.exit(1,f"Analysis failed: {e}\n")
    return 2 if result["analysis_limited"] or result["collection_limited"] else 0
if __name__=="__main__":
    raise SystemExit(main())
