"""Conservative Linux auth and executable metadata normalization; no raw messages."""
import datetime as dt
import ipaddress
import posixpath
import re
from collections import defaultdict, deque

MAX_LINE = 16384
MONTHS = dict(zip("jan feb mar apr may jun jul aug sep oct nov dec".split(), range(1,13)))
MONTHS.update(ene=1,abr=4,ago=8,dic=12)
MONTH_NAMES = tuple("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())
PREFIX = re.compile(r"^/var/log/(?:auth\.log|secure|syslog|messages)(?:\.[0-9]{1,3}|[-.][0-9]{8})?(?:\.gz)?:")
LEGACY = re.compile(r"^([A-Za-z]{3})\s+([0-9]{1,2})\s+([0-9]{2}):([0-9]{2}):([0-9]{2})\s+")
RECORD = re.compile(r"^\S{1,255}\s+(sshd(?:-session)?|sudo|passwd|chpasswd)(?:\[([0-9]{1,10})\])?:\s*(.*)$")
ACCOUNT = r"[A-Za-z0-9_.@$-]{1,128}"
SSH = re.compile(rf"^(Accepted|Failed) (password|publickey|keyboard-interactive(?:/pam)?) for (?:invalid user )?({ACCOUNT}) from ([0-9A-Fa-f:.]{{1,45}}) port ([0-9]{{1,5}})(?: ssh2)?(?:[: ].*)?$")
SUDO_ACTOR = re.compile(rf"^({ACCOUNT})\s*:\s*")
SUDO_COMMAND = re.compile(r";\s*COMMAND=")
PASSWORD = re.compile(rf"^pam_unix\((?:passwd|chpasswd):chauthtok\): password changed for ({ACCOUNT})\s*$")
PROC_EXE = re.compile(r"^lrwx[-rwxstST]{6}\s+\d+\s+\S+\s+\S+\s+\d+\s+.{1,80}?\s+/proc/([0-9]{1,10})/exe -> (/?memfd:[^\r\n]{1,512})$")
RULES = {
    "AH-LNX-005": ("medium", "Burst of failed Linux SSH authentications", "Review the source and account against approved administration; corroborate with independent authentication records."),
    "AH-LNX-006": ("medium", "Privileged sudo command references a temporary executable", "Review the authorized change context and independently verify the referenced executable."),
    "AH-LNX-007": ("medium", "Memory-backed executable observed in Linux process metadata", "Review process provenance and approved software; memfd alone does not establish maliciousness."),
    "AH-LNX-008": ("medium", "Multiple Linux account password changes in a short interval", "Compare against authorized PAM rotation and recovery activity before escalation."),
}

ISO_PREFIX = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2}))\s+")
RFC5424 = re.compile(r"^<([0-9]{1,3})>1 (\S{1,80}) (\S{1,255}) (\S{1,48}) (\S{1,128}) (\S{1,32}) (.*)$")
LEGACY_PRIORITY = re.compile(r"^<([0-9]{1,3})>")

def utc(value):
    try:
        # Only explicit offsets; RFC3339 -00:00 means unknown local offset.
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})", value) or value.endswith(("-00:00","-0000")):
            return None
        if not value.endswith("Z"):
            offset=value[-6:].replace(":","") if value[-3]==":" else value[-5:]
            if int(offset[1:3])>=24 or int(offset[3:])>=60:return None
        clock = dt.datetime.fromisoformat(value.replace("Z","+00:00").replace(",","."))
        return clock.astimezone(dt.timezone.utc).isoformat(timespec="microseconds").replace("+00:00","Z")
    except (ValueError, OverflowError):
        return None

def clock_context(year, offset):
    if year is None and offset is None:return None
    if type(year) is not int or not 1970<=year<=9998 or not isinstance(offset,str) or not re.fullmatch(r"[+-]\d{2}:\d{2}",offset) or offset=="-00:00":
        raise ValueError("legacy clock requires a trusted four-digit year and fixed UTC offset")
    if utc(f"{year}-01-01T00:00:00{offset}") is None:raise ValueError("invalid legacy offset")
    return (year,offset)

def rfc_message(data):
    """Skip bounded RFC5424 structured data without exposing values."""
    if data.startswith("- "):return data[2:]
    pos=0
    while pos<len(data) and data[pos]=="[":
        pos+=1
        while pos<len(data):
            if data[pos]=="\\":pos+=2;continue
            if data[pos]=="]":pos+=1;break
            pos+=1
        else:return None
    return data[pos+1:] if pos and data[pos:pos+1]==" " else None

def split_log_clock(line,context=None):
    """Return timestamp, clock semantics, body and optional legacy clock."""
    line=PREFIX.sub("",line,count=1)
    r=RFC5424.fullmatch(line)
    if r:
        if int(r[1])>191:return None
        stamp=utc(r[2]);message=rfc_message(r[7])
        if message is None:return None
        pid=r[5]
        if pid!="-" and not re.fullmatch(r"[0-9]{1,10}",pid):return None
        body=f"{r[3]} {r[4]}"+(f"[{pid}]" if pid!="-" else "")+": "+message
        return stamp, "source" if stamp else "unresolved_source", body, None
    pri=LEGACY_PRIORITY.match(line)
    if pri:
        if int(pri[1])>191:return None
        line=line[pri.end():]
    match=ISO_PREFIX.match(line)
    if match:
        stamp=utc(match[1])
        return stamp,"source" if stamp else "unresolved_source",line[match.end():],None
    match=LEGACY.match(line)
    if not match:return None
    month=MONTHS.get(match[1].lower())
    if month is None:return None
    try:
        day,hour,minute,second=map(int,match.groups()[1:])
        dt.datetime(2000,month,day,hour,minute,second)
    except ValueError:return None
    legacy=f"{MONTH_NAMES[month-1]} {day:02d} {hour:02d}:{minute:02d}:{second:02d}"
    stamp=None
    if context:
        year,offset=context
        stamp=utc(f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}{offset}")
    return stamp,"operator_context" if stamp else "unresolved_source",line[match.end():],legacy

def memfd_image(value):
    return isinstance(value,str) and len(value)<=4096 and bool(re.fullmatch(r"/?memfd:[^\r\n\x00]{1,4080}",value))

def auth_line(line,context=None):
    """Parse known authentication records; contextual dates never masquerade as source time."""
    if len(line)>MAX_LINE or not any(marker in line for marker in ("sshd","sudo","passwd")):
        return None
    parsed=split_log_clock(line,context)
    if parsed is None:return None
    stamp,basis,body,legacy=parsed
    rec=RECORD.match(body)
    if not rec:
        return None
    program,pid,message=rec.groups()
    if pid and not 0<int(pid)<=2**32-1:
        return None
    fields={"program":program}
    if pid:fields["pid"]=int(pid)
    if legacy:fields["legacy_clock"]=legacy
    if program.startswith("sshd"):
        match=SSH.fullmatch(message)
        if not match:return None
        outcome,method,account,address,port=match.groups()
        try:address=str(ipaddress.ip_address(address))
        except ValueError:return None
        if not 1<=int(port)<=65535:return None
        fields.update(action="ssh_success" if outcome=="Accepted" else "ssh_failure",auth_method=method,
                      account=account,source_ip=address,source_port=int(port))
    elif program=="sudo":
        actor=SUDO_ACTOR.match(message)
        if not actor:return None
        rest=message[actor.end():]
        command_field=SUDO_COMMAND.search(rest)
        if not command_field:return None
        attributes=rest[:command_field.start()].split(";")
        if len(attributes)>6 or any(len(x)>2048 for x in attributes):return None
        users=[x.strip() for x in attributes if x.strip().startswith("USER=")]
        if users!=["USER=root"]:return None
        command_parts=rest[command_field.end():].split(maxsplit=1)
        if not command_parts or len(command_parts[0])>4096:return None
        account,command=actor[1],command_parts[0]
        # Do not store commands, arguments or executable names.
        path=posixpath.normpath(command)
        suspicious=command.startswith("/") and any(path.startswith(p+"/") for p in ("/tmp","/var/tmp","/dev/shm"))
        fields.update(action="sudo_root_temp" if suspicious else "sudo_root",account=account)
    else:
        match=PASSWORD.fullmatch(message)
        if not match:return None
        fields.update(action="password_changed",account=match[1])
    return {"timestamp":stamp,"time_basis":basis,"fields":fields}

def snapshot_line(line):
    """Recognize only explicit ls-style /proc/PID/exe symlink rows from text exports."""
    if len(line)>MAX_LINE or "/exe -> " not in line or "memfd:" not in line:return None
    match=PROC_EXE.fullmatch(line)
    if not match or not memfd_image(match[2]) or not 0<int(match[1])<=2**32-1:return None
    return {"timestamp":None,"time_basis":"unresolved_source","fields":{"pid":int(match[1]),"action":"memfd_executable"}}

def candidates(events):
    """Yield (rule, references, details) from one host/acquisition. Never time-link unresolved records."""
    # Track bounded unique records and capped rolling windows. Each source record
    # remains in the timeline; overlapping log copies must not inflate alert thresholds.
    unique=set();memfd=set();failures=defaultdict(deque);reported=set()
    passwords=deque();password_reported=False
    def ref(e):return {**e["source"],"event_id":e["id"]}
    for ev in events:
        f=ev["fields"];action=f.get("action")
        detail={"timestamp":ev["timestamp"],"time_basis":ev["time_basis"]}
        if f.get("legacy_clock"):detail["legacy_clock"]=f["legacy_clock"]
        if (ev["type"]=="process" and memfd_image(f.get("image"))) or action=="memfd_executable":
            pid=f.get("pid")
            key=(pid,ev["source"]["artifact"])  # one per source snapshot, not inferred cross-file identity
            if key not in memfd:
                memfd.add(key)
                yield "AH-LNX-007",[ref(ev)],{**detail,"pid":pid}
        if action not in {"ssh_failure","ssh_success","sudo_root_temp","password_changed"}:continue
        key=(action,ev["timestamp"] if ev["time_basis"]=="source" else f.get("legacy_clock"),
             f.get("pid"),f.get("account"),f.get("source_ip"),f.get("source_port"),f.get("auth_method"))
        if key in unique:continue
        unique.add(key)
        if action=="sudo_root_temp":
            yield "AH-LNX-006",[ref(ev)],detail
        if ev["time_basis"]!="source" or not ev["timestamp"]:continue
        clock=dt.datetime.fromisoformat(ev["timestamp"].replace("Z","+00:00"))
        if action=="ssh_failure":
            ip=f["source_ip"]
            if ip in reported:continue
            bucket=failures[ip]
            while bucket and (clock-bucket[0][0]).total_seconds()>600:bucket.popleft()
            bucket.append((clock,ref(ev)))
            if len(bucket)>=5:
                reported.add(ip)
                yield "AH-LNX-005",[x[1] for x in bucket],{**detail,"source_ip":ip,"threshold":5,"window_seconds":600}
                del failures[ip]
        elif action=="password_changed" and not password_reported:
            while passwords and (clock-passwords[0][0]).total_seconds()>60:passwords.popleft()
            # Retain only the newest record for each account, max two until threshold.
            passwords=deque(x for x in passwords if x[1]!=f["account"])
            passwords.append((clock,f["account"],ref(ev)))
            if len(passwords)>=3:
                password_reported=True
                yield "AH-LNX-008",[x[2] for x in passwords],{**detail,"account_count":3,"window_seconds":60}
