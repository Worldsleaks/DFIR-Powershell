"""Common/combined access-log metadata, without requests, query strings or user-agent."""
import re

# Common/combined access-log subset. Do not retain URL, user, referrer,
# user agent or arbitrary quoted fields. Explicit offset required.
WEB_ACCESS={"logs/web/nginx_access.log.tail","logs/web/apache2_access.log.tail","logs/web/httpd_access_log.tail"}
WEB_LINE=re.compile(r'^([^ ]+) [^ ]+ [^ ]+ \[([0-9]{2})/([A-Za-z]{3})/([0-9]{4}):([0-9]{2}:[0-9]{2}:[0-9]{2}) ([+-][0-9]{4})\] "([A-Z]{3,12}) [^"\r\n]*" ([1-5][0-9]{2}) ([0-9]+|-)')
METHODS={"GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS","CONNECT","TRACE"}
MONTHS={v:i for i,v in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(),1)}

def parse_web_access(raw):
    from .timeline import timestamp, uint64, addr
    try:
        if len(raw)>16384:return None
        match=WEB_LINE.match(raw.decode("utf-8"))
        if not match:return None
        ip,day,month,year,clock,offset,method,status,size=match.groups()
        if month not in MONTHS or method not in METHODS or not addr(ip):return None
        iso=f"{year}-{MONTHS[month]:02d}-{day}T{clock}{offset[:3]}:{offset[3:]}"
        if int(offset[1:3])>23 or int(offset[3:])>59:return None
        ts=timestamp(iso)
        if ts is None:return None
        n=uint64(size) if size!="-" else None
        return {"source_ip":addr(ip),"timestamp_utc":ts,"method":method,"http_status":int(status),"bytes":int(n) if n is not None and int(n)<=2**53-1 else None}
    except (ValueError,UnicodeError,OverflowError):return None


WEB_ROTATION=re.compile(r"logs/rotated/(?:nginx_access\.log|apache2_access\.log|httpd_access_log)(?:\.[1-9][0-9]{0,2}|[-.][0-9]{8})(?:\.gz)?\Z")
