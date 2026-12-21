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
PREFIX = re.compile(r"^/var/log/(?:auth\.log|secure)(?:\.[0-9]{1,3})?(?:\.gz)?:")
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

def utc(value):
    try:
        # Restrict source dates to an actual full date and explicit offset.
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})", value):
            return None
        clock = dt.datetime.fromisoformat(value.replace("Z","+00:00"))
        return clock.astimezone(dt.timezone.utc).isoformat(timespec="microseconds").replace("+00:00","Z")
    except (ValueError, OverflowError):
        return None

def memfd_image(value):
    return isinstance(value,str) and len(value)<=4096 and bool(re.fullmatch(r"/?memfd:[^\r\n\x00]{1,4080}",value))

def auth_line(line):
    """Return only explicit structured observations; a missing year/offset stays unresolved."""
    if len(line)>MAX_LINE or not any(marker in line for marker in ("sshd","sudo","passwd")):
        return None
    line=PREFIX.sub("",line,count=1)
    legacy=None
    first, sep, remainder=line.partition(" ")
    stamp=utc(first) if sep else None
    if stamp:
        body=remainder.lstrip()
    else:
        match=LEGACY.match(line)
        if not match:
            return None
        month=MONTHS.get(match[1].lower())
        if month is None:
            return None
        try:
            day,hour,minute,second=map(int,match.groups()[1:])
            dt.datetime(2000,month,day,hour,minute,second)
        except ValueError:
            return None
        legacy=f"{MONTH_NAMES[month-1]} {day:02d} {hour:02d}:{minute:02d}:{second:02d}"
        body=line[match.end():]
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
    return {"timestamp":stamp,"time_basis":"source" if stamp else "unresolved_source","fields":fields}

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
