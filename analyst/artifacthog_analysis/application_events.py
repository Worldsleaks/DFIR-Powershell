"""Recognize allowlisted enterprise log envelopes without messages or queries."""
import re
from .linux_events import utc,split_log_clock
from .evidence import strict_json

APP_BASE=r"(?:mysql_error\.log|mariadb_mariadb\.log|mysqld\.log|postgresql_(?:postgresql\.log|postgresql-[0-9]{1,2}-[A-Za-z0-9_-]{1,64}\.log)|redis_(?:redis-server|redis)\.log|mongodb_mongod\.log|rabbitmq_rabbit\.log|haproxy\.log)"
APP_NAME=re.compile(r"^(?:logs/apps/"+APP_BASE+r"\.tail|logs/rotated/"+APP_BASE+r"(?:\.[1-9][0-9]{0,2}|[-.][0-9]{8})(?:\.gz)?)$")
ROOTS=("docker-containers","podman-containers","containerd-namespaces","kubelet-pods","lxc","systemd-generators","systemd-generators-early","systemd-generators-late")
SEVERITY={"LOG":"info","INFO":"info","NOTE":"info","WARNING":"warning","WARN":"warning","ERROR":"error","FATAL":"fatal","PANIC":"fatal","DEBUG":"debug","DEBUG1":"debug","DEBUG2":"debug","DEBUG3":"debug","DEBUG4":"debug","DEBUG5":"debug"}
MONGO_LEVEL={"I":"info","W":"warning","E":"error","F":"fatal","D":"debug","D1":"debug","D2":"debug","D3":"debug","D4":"debug","D5":"debug"}
# PostgreSQL explicit UTC marker or ISO offset. No inferred local timezone.
PG=re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?) UTC \[([0-9]{1,10})\] ([A-Z0-9]{3,8}):")
LEVEL=re.compile(r"(?:^|\s|\[)(ERROR|WARNING|WARN|INFO|NOTE|FATAL|PANIC|DEBUG[1-5]?|LOG)(?:\]|:|\s)")
def app_kind(name):
    for prefix,label in (("postgresql","postgresql"),("mysql","mysql"),("mariadb","mariadb"),("redis","redis"),("mongodb","mongodb"),("rabbitmq","rabbitmq"),("haproxy","haproxy")):
        if name.split("/")[-1].startswith(prefix):return label
    return None

def parse_application(name,line):
    if not APP_NAME.fullmatch(name) or len(line)>16384:return None
    kind=app_kind(name)
    if kind is None:return None
    try:
        text=line.decode("utf-8").rstrip("\r\n")
        fields={"application_kind":kind}
        if kind=="mongodb":
            row=strict_json(text)
            if not isinstance(row,dict) or not isinstance(row.get("t"),dict):return None
            stamp=utc(row["t"].get("$date",""))
            level=MONGO_LEVEL.get(row.get("s"))
        else:
            pg=PG.match(text) if kind=="postgresql" else None
            if pg:
                stamp=utc(pg[1]+"Z");fields["pid"]=int(pg[2]);level=SEVERITY.get(pg[3])
            else:
                result=split_log_clock(text)
                stamp=result[0] if result and result[1]=="source" else None
                search=LEVEL.search(result[2]) if result else None
                level=SEVERITY.get(search[1]) if search else None
        if not stamp:return None
        if level:fields["application_level"]=level
        return stamp,fields
    except (ValueError,TypeError,AttributeError,RecursionError,UnicodeError):return None
