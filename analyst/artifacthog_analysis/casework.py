"""Local SQLite case management, derived records, cross-host leads and analyst review."""
import argparse
import contextlib
import datetime as dt
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from . import __version__
from .detections import analyze, valid_ip
from .evidence import Evidence, HEX, is_link, safe_output
from .report import exclusive
from .report_locale import LANGUAGES
from .timeline import build_timeline, timestamp

APP_ID=0x41484F47  # AHOG
SCHEMA_VERSION=1
MAX_DB=1024**3
MAX_ACQUISITIONS=50
MAX_EVENTS=250000
MAX_FINDINGS=20000
MAX_OBSERVATIONS=300000
MAX_IOCS=1000
MAX_REVIEWS=20000
MAX_PAIRS=5000
MAX_PAIR_CHECKS=300000
MAX_IOC_MATCHES=5000
LABEL=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
REVIEW_STATES=("unreviewed","investigating","dismissed","confirmed")
SCHEMA="""
CREATE TABLE case_meta(case_id TEXT PRIMARY KEY, created_utc TEXT NOT NULL, schema_version INTEGER NOT NULL);
CREATE TABLE acquisitions(
  evidence_sha256 TEXT PRIMARY KEY, manifest_sha256 TEXT NOT NULL UNIQUE,
  host_id TEXT NOT NULL, platform TEXT NOT NULL, analysis_version TEXT NOT NULL,
  source_path TEXT NOT NULL, source_directory INTEGER NOT NULL, imported_utc TEXT NOT NULL,
  metadata TEXT NOT NULL);
CREATE INDEX acquisitions_host ON acquisitions(host_id);
CREATE TABLE events(
  evidence_sha256 TEXT NOT NULL REFERENCES acquisitions(evidence_sha256), event_id TEXT NOT NULL,
  timestamp_utc TEXT NOT NULL, event_type TEXT NOT NULL, time_basis TEXT NOT NULL, payload TEXT NOT NULL,
  PRIMARY KEY(evidence_sha256,event_id));
CREATE INDEX events_time ON events(timestamp_utc,evidence_sha256,event_id);
CREATE INDEX events_type ON events(event_type,timestamp_utc);
CREATE TABLE findings(
  finding_id TEXT PRIMARY KEY, evidence_sha256 TEXT NOT NULL REFERENCES acquisitions(evidence_sha256),
  severity TEXT NOT NULL, rule_id TEXT NOT NULL, payload TEXT NOT NULL);
CREATE INDEX findings_evidence ON findings(evidence_sha256);
CREATE TABLE observations(
  observation_id INTEGER PRIMARY KEY, evidence_sha256 TEXT NOT NULL REFERENCES acquisitions(evidence_sha256),
  kind TEXT NOT NULL, value TEXT NOT NULL, role TEXT NOT NULL, timestamp_utc TEXT NOT NULL,
  time_basis TEXT NOT NULL, payload TEXT NOT NULL);
CREATE INDEX observations_value ON observations(kind,value,timestamp_utc,observation_id);
CREATE TABLE iocs(kind TEXT NOT NULL,value TEXT NOT NULL,note TEXT NOT NULL,added_utc TEXT NOT NULL,
                  PRIMARY KEY(kind,value));
CREATE TABLE reviews(review_id INTEGER PRIMARY KEY,finding_id TEXT NOT NULL REFERENCES findings(finding_id),
                     disposition TEXT NOT NULL, analyst TEXT NOT NULL,note TEXT NOT NULL,reviewed_utc TEXT NOT NULL);
CREATE INDEX reviews_finding ON reviews(finding_id,review_id);
"""

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds").replace("+00:00","Z")

def label(value):
    if not isinstance(value,str) or not LABEL.fullmatch(value):raise ValueError("use a 1–64 character case/host/analyst label")
    return value

def note(value):
    if not isinstance(value,str) or len(value)>512 or any(not c.isprintable() for c in value):raise ValueError("note must be at most 512 printable characters")
    return value

def encode(value):
    return json.dumps(value,ensure_ascii=True,separators=(",",":"),sort_keys=True,allow_nan=False)

def info_path(path):
    p=Path(path).absolute()
    if is_link(p) or not p.is_file() or p.stat().st_size>MAX_DB:raise ValueError("trusted regular case database required")
    # SQLite sidecars must also be under operator control. No symlink/reparse sidecars.
    for suffix in ("-journal","-wal","-shm"):
        q=Path(str(p)+suffix)
        if is_link(q) or (q.exists() and not q.is_file()):raise ValueError("unsafe SQLite sidecar")
    return p

def connect(path,readonly=False,initial=False):
    p=info_path(path)
    conn=sqlite3.connect(p.as_uri()+"?mode="+("ro" if readonly else "rw"),uri=True,timeout=5)
    conn.row_factory=sqlite3.Row
    try:
        conn.execute("PRAGMA trusted_schema=OFF")
        conn.execute("PRAGMA foreign_keys=ON")
        if not initial:
            if conn.execute("PRAGMA application_id").fetchone()[0]!=APP_ID or conn.execute("PRAGMA user_version").fetchone()[0]!=SCHEMA_VERSION:
                raise ValueError("unsupported case database schema")
        if readonly:conn.execute("PRAGMA query_only=ON")
        else:
            page=conn.execute("PRAGMA page_size").fetchone()[0]
            conn.execute(f"PRAGMA max_page_count={MAX_DB//page}")
            conn.execute("PRAGMA synchronous=FULL")
        return conn
    except BaseException:
        conn.close();raise

@contextlib.contextmanager
def database(path,readonly=False,initial=False):
    conn=connect(path,readonly,initial)
    try:yield conn
    finally:conn.close()

def init_case(path,case_id):
    label(case_id);p=Path(path).absolute()
    if not p.parent.is_dir() or any(Path(str(p)+s).exists() or is_link(Path(str(p)+s)) for s in ("-journal","-wal","-shm")):
        raise ValueError("new database in a trusted directory required")
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(fd)
    try:
        with database(p,initial=True) as db:
            db.executescript("BEGIN IMMEDIATE;"+SCHEMA+f"PRAGMA application_id={APP_ID};PRAGMA user_version={SCHEMA_VERSION};")
            db.execute("INSERT INTO case_meta VALUES(?,?,?)",(case_id,now(),SCHEMA_VERSION))
            db.commit()
    except BaseException:
        p.unlink(missing_ok=True)
        raise

def count(db,table):
    # Table names are fixed internal literals only.
    if table not in {"acquisitions","events","findings","observations","iocs","reviews"}:raise ValueError("invalid table")
    return db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0]

def capacity(db,table,additional,maximum):
    if count(db,table)+additional>maximum:raise ValueError("case capacity reached: "+table)

def outside_evidence(target,evidence):
    target=Path(target).resolve();evidence=Path(evidence).resolve()
    if target==evidence or (evidence.is_dir() and evidence in target.parents):
        raise ValueError("case database must be outside source evidence")

def observations(timeline,detection,observed_at):
    result=[]
    for ev in timeline["events"]:
        f=ev["fields"]
        # Explicit roles only. An EVTX source/destination is not assumed to be remote/local.
        roles=("remote_address",) if ev["type"]=="network_connection" else ("source_ip","destination_ip") if ev["type"]=="windows_event" else ("source_ip",) if ev["type"]=="web_event" else ("source_ip",) if ev["type"]=="log_event" and f.get("action") in ("ssh_success","ssh_failure") else ()
        for role in roles:
            ip=valid_ip(f.get(role))
            if ip:
                result.append({"kind":"ip","value":ip,"role":role,"timestamp":ev["timestamp"],"time_basis":ev["time_basis"],
                               "source":{**ev["source"],"event_id":ev["id"]}})
    for row in detection["file_hash_observations"]:
        result.append({**row,"timestamp":observed_at,"time_basis":"collector_end_observation"})
    return result

def ingest(db_path,host_id,evidence_path,verifier,expected=None,*,factory=None):
    label(host_id)
    factory=factory or Evidence
    outside_evidence(db_path,evidence_path)
    for suffix in ("-journal","-wal","-shm"):
        outside_evidence(str(db_path)+suffix,evidence_path)
    with database(db_path,readonly=True) as db:
        capacity(db,"acquisitions",1,MAX_ACQUISITIONS)
    # No database writes before verified parsing completes. Fail closed on any integrity error.
    with factory(evidence_path,verifier,expected) as evidence:
        timeline=build_timeline(evidence)
        detection=analyze(evidence,timeline)
        observed_at=timestamp(evidence.meta.get("CollectionEndedUtc"))
        obs=observations(timeline,detection,observed_at)
        meta={k:timeline[k] for k in ("collection_status","collection_limited","analysis_limited","coverage","outcomes","warnings","digest_compared","status_validated")}
        meta["detection_coverage"]=detection["coverage"]
        meta["detection_warnings"]=detection["warnings"]
        meta["limited"]=detection["limited"]
        meta["ruleset"]=detection["ruleset"]
        meta["acquisition_start_utc"]=timestamp(evidence.meta.get("StartedUtc"))
        meta["acquisition_end_utc"]=observed_at
        meta["event_count"]=len(timeline["events"])
        meta["finding_count"]=len(detection["findings"])
        meta["observation_count"]=len(obs)
        source=str(evidence.path.resolve());directory=int(evidence.zip is None)
        digest=timeline["evidence_sha256"];manifest=timeline["manifest_sha256"]
    with database(db_path) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM acquisitions WHERE evidence_sha256=? OR manifest_sha256=?",(digest,manifest)).fetchone():
                raise ValueError("evidence or sealed manifest already imported; no duplicate acquisition")
            for table,rows,maximum in (("acquisitions",[meta],MAX_ACQUISITIONS),("events",timeline["events"],MAX_EVENTS),
                                      ("findings",detection["findings"],MAX_FINDINGS),("observations",obs,MAX_OBSERVATIONS)):
                capacity(db,table,len(rows),maximum)
            db.execute("INSERT INTO acquisitions VALUES(?,?,?,?,?,?,?,?,?)",(digest,manifest,host_id,timeline["platform"],__version__,source,directory,now(),encode(meta)))
            db.executemany("INSERT INTO events VALUES(?,?,?,?,?,?)",[(digest,e["id"],e["timestamp"],e["type"],e["time_basis"],encode(e)) for e in timeline["events"]])
            db.executemany("INSERT INTO findings VALUES(?,?,?,?,?)",[(f["finding_id"],digest,f["severity"],f["rule_id"],encode(f)) for f in detection["findings"]])
            db.executemany("INSERT INTO observations(evidence_sha256,kind,value,role,timestamp_utc,time_basis,payload) VALUES(?,?,?,?,?,?,?)",
                           [(digest,o["kind"],o["value"],o["role"],o["timestamp"],o["time_basis"],encode(o)) for o in obs])
    return {"evidence_sha256":digest,"manifest_sha256":manifest,"host_id":host_id,**meta}

def case_summary(db):
    case=dict(db.execute("SELECT * FROM case_meta").fetchone())
    acquisitions=[]
    for row in db.execute("SELECT evidence_sha256,manifest_sha256,host_id,platform,analysis_version,imported_utc,metadata FROM acquisitions ORDER BY host_id,evidence_sha256"):
        item=dict(row);item.update(json.loads(item.pop("metadata")));acquisitions.append(item)
    return {"schema":"artifacthog.case/1","case":case,"acquisitions":acquisitions,
            "counts":{t:count(db,t) for t in ("acquisitions","events","findings","observations","iocs","reviews")},
            "hosts":len({a["host_id"] for a in acquisitions}),
            "limited":not acquisitions or any(a["limited"] or a["analysis_version"]!=__version__ for a in acquisitions),
            "limitation":"Local derived case index, not original evidence or authenticated host identity; reverify source copies before relying on findings."}

def search_events(db,host=None,event_type=None,start=None,end=None,limit=100,offset=0):
    if type(limit) is not int or not 1<=limit<=500 or type(offset) is not int or not 0<=offset<=MAX_EVENTS:raise ValueError("invalid paging")
    clauses=[];params=[]
    if host is not None:clauses.append("a.host_id=?");params.append(label(host))
    if event_type is not None:
        if event_type not in {"process","network_connection","log_event","audit_event","software_install_event","windows_event","socket_owner","process_cpu","web_event","prefetch_run"}:raise ValueError("invalid event type")
        clauses.append("e.event_type=?");params.append(event_type)
    for value,op in ((start,">="),(end,"<=")):
        if value is not None:
            ts=timestamp(value)
            if not ts:raise ValueError("explicit timezone required")
            clauses.append("e.timestamp_utc"+op+"?");params.append(ts)
    if start is not None or end is not None:clauses.append("e.time_basis != 'unresolved_source'")
    if start and end and timestamp(start)>timestamp(end):raise ValueError("invalid time range")
    sql="SELECT a.host_id,e.evidence_sha256,e.payload FROM events e JOIN acquisitions a USING(evidence_sha256)"
    if clauses:sql+=" WHERE "+" AND ".join(clauses)
    sql+=" ORDER BY e.timestamp_utc,e.evidence_sha256,e.event_id LIMIT ? OFFSET ?"
    rows=[{"host_id":r[0],"evidence_sha256":r[1],**json.loads(r[2])} for r in db.execute(sql,(*params,limit+1,offset))]
    return {"events":rows[:limit],"next_offset":offset+limit if len(rows)>limit else None,"limited":case_summary(db)["limited"]}

def add_ioc(db,raw,description=""):
    kind,sep,value=raw.partition(":")
    if not sep or kind not in ("ip","sha256"):raise ValueError("use ip: or sha256: for local IOC registration")
    value=valid_ip(value) if kind=="ip" else value.lower() if HEX.fullmatch(value) else None
    if not value:raise ValueError("invalid indicator")
    with db:
        db.execute("BEGIN IMMEDIATE");capacity(db,"iocs",1,MAX_IOCS)
        db.execute("INSERT INTO iocs VALUES(?,?,?,?)",(kind,value,note(description),now()))
    return {"kind":kind,"value":value}

def review(db,finding_id,disposition,analyst,comment):
    if not HEX.fullmatch(finding_id) or disposition not in REVIEW_STATES or not comment.strip():raise ValueError("valid finding, review disposition and nonempty note required")
    with db:
        db.execute("BEGIN IMMEDIATE")
        capacity(db,"reviews",1,MAX_REVIEWS)
        if not db.execute("SELECT 1 FROM findings WHERE finding_id=?",(finding_id,)).fetchone():raise ValueError("unknown finding")
        db.execute("INSERT INTO reviews(finding_id,disposition,analyst,note,reviewed_utc) VALUES(?,?,?,?,?)",
                   (finding_id,disposition,label(analyst),note(comment),now()))

def finding_rows(db,limit=MAX_FINDINGS,offset=0):
    if type(limit) is not int or not 1<=limit<=MAX_FINDINGS or not 0<=offset<=MAX_FINDINGS:raise ValueError("invalid paging")
    sql="""SELECT f.payload,a.host_id,r.disposition,r.analyst,r.note,r.reviewed_utc
           FROM findings f JOIN acquisitions a USING(evidence_sha256)
           LEFT JOIN reviews r ON r.review_id=(SELECT MAX(review_id) FROM reviews WHERE finding_id=f.finding_id)
           ORDER BY CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,f.finding_id LIMIT ? OFFSET ?"""
    result=[]
    for r in db.execute(sql,(limit,offset)):
        item=json.loads(r[0]);item["host_id"]=r[1];item["disposition"]=r[2] or "unreviewed"
        if r[2]:item["latest_review"]={"analyst":r[3],"note":r[4],"reviewed_utc":r[5]}
        result.append(item)
    return result

def observation_ref(row):
    return {"host_id":row["host_id"],"evidence_sha256":row["evidence_sha256"],"analysis_version":row["analysis_version"],**json.loads(row["payload"])}

def correlate(db,window=3600,include_private=False,source_only=False):
    if type(window) is not int or not 1<=window<=86400:raise ValueError("window must be 1–86400 seconds")
    links=[];seen=set();recent={};previous=None;checks=0;limited=False
    sql="""SELECT o.*,a.host_id,a.analysis_version FROM observations o JOIN acquisitions a USING(evidence_sha256)
           WHERE o.kind='ip' ORDER BY o.value,o.timestamp_utc,o.observation_id"""
    for row in db.execute(sql):
        if row["time_basis"]=="unresolved_source" or source_only and row["time_basis"]!="source":continue
        ip=ipaddress.ip_address(row["value"])
        if not include_private and not ip.is_global:continue
        if row["value"]!=previous:recent={};previous=row["value"]
        clock=dt.datetime.fromisoformat(row["timestamp_utc"].replace("Z","+00:00"))
        # Rows are ordered by indicator and UTC. Drop expired hosts before pair checks.
        while recent:
            oldest=next(iter(recent))
            if (clock-recent[oldest][0]).total_seconds()<=window:break
            del recent[oldest]
        for host,(prior_time,prior) in recent.items():
            if host==row["host_id"]:continue
            checks+=1
            if checks>MAX_PAIR_CHECKS:limited=True;break
            gap=(clock-prior_time).total_seconds()
            key=(row["value"],*sorted((host,row["host_id"])))
            if gap<0 or gap>window or key in seen:continue
            if len(links)>=MAX_PAIRS:limited=True;break
            seen.add(key)
            links.append({"type":"shared_ip_observation","indicator":row["value"],"gap_seconds":gap,
                          "confidence":"candidate","references":[observation_ref(prior),observation_ref(row)],
                          "limitation":"Shared address and bounded time gap only; not communication, lateral movement or common compromise."})
        if limited:break
        recent.pop(row["host_id"],None)  # refresh insertion order for expiry
        recent[row["host_id"]]=(clock,row)
    match_sql="""SELECT o.*,a.host_id,a.analysis_version,i.note FROM observations o JOIN acquisitions a USING(evidence_sha256)
                 JOIN iocs i ON i.kind=o.kind AND i.value=o.value ORDER BY o.kind,o.value,o.observation_id LIMIT ?"""
    matches=[{**observation_ref(row),"indicator_note":row["note"]} for row in db.execute(match_sql,(MAX_IOC_MATCHES+1,))]
    if len(matches)>MAX_IOC_MATCHES:limited=True
    # Correlate only operator-registered persistence file hashes, avoiding noise
    # from ubiquitous legitimate files. Keep one provenance reference per host.
    hash_groups={}
    for match in matches[:MAX_IOC_MATCHES]:
        if match["kind"]=="sha256":
            hash_groups.setdefault(match["value"],{}).setdefault(match["host_id"],match)
    for value,hosts in sorted(hash_groups.items()):
        if len(hosts)<2:continue
        if len(links)>=MAX_PAIRS:limited=True;break
        links.append({"type":"shared_registered_file_hash","indicator":value,"gap_seconds":None,
                      "confidence":"candidate","references":[hosts[k] for k in sorted(hosts)],
                      "limitation":"Identical captured persistence-file hash on distinct operator-labelled hosts; no execution, time or maliciousness inference."})
    return {"schema":"artifacthog.cross_host/1","analysis_version":__version__,"window_seconds":window,
            "included_non_global_ips":include_private,"source_only":source_only,
            "links":links,"ioc_matches":matches[:MAX_IOC_MATCHES],"limited":limited or case_summary(db)["limited"],
            "limitation":"First qualifying pair per IP and distinct operator host labels; registered SHA-256 matches may link identical captured persistence files. No PID matching across hosts. Snapshot times are observations; shared infrastructure and clock skew can mislead. IOC matches are exact local observations, not verdicts."}

def new_case_output(db,path,db_path):
    result=safe_output(path,db_path)
    resolved=result.resolve()
    if any(resolved==Path(str(Path(db_path).resolve())+s) for s in ("-journal","-wal","-shm")):raise ValueError("output conflicts with database sidecar")
    for row in db.execute("SELECT source_path,source_directory FROM acquisitions"):
        source=Path(row[0]).resolve()
        if resolved==source or row[1] and source in resolved.parents:raise ValueError("output must be outside imported evidence directories")
    return result

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    for name in ("init","add","status","events","findings","ioc-add","ioc-list","review","review-history","correlate","report"):
        cmd=sub.add_parser(name);cmd.add_argument("--db",required=True)
        if name=="init":cmd.add_argument("--case-id",required=True)
        if name=="add":
            cmd.add_argument("--host-id",required=True);cmd.add_argument("--evidence",required=True);cmd.add_argument("--verifier",required=True);cmd.add_argument("--sha256")
        if name in ("events","findings"):
            cmd.add_argument("--limit",type=int,default=100);cmd.add_argument("--offset",type=int,default=0)
        if name=="events":
            cmd.add_argument("--host-id");cmd.add_argument("--event-type");cmd.add_argument("--start");cmd.add_argument("--end")
        if name=="ioc-add":cmd.add_argument("--indicator",required=True);cmd.add_argument("--note",default="")
        if name=="review-history":cmd.add_argument("--finding-id",required=True)
        if name=="review":
            cmd.add_argument("--finding-id",required=True);cmd.add_argument("--disposition",choices=REVIEW_STATES,required=True)
            cmd.add_argument("--analyst",required=True);cmd.add_argument("--note",required=True)
        if name=="report":cmd.add_argument("--language",choices=LANGUAGES,default="en")
        if name in ("correlate","report"):
            cmd.add_argument("--output",required=True);cmd.add_argument("--window-seconds",type=int,default=3600)
            cmd.add_argument("--include-private-ip",action="store_true");cmd.add_argument("--source-only",action="store_true",help="limit time-based IP links to source timestamps; exact registered hash matches remain non-temporal")
    a=p.parse_args(argv)
    try:
        if a.command=="init":
            init_case(a.db,a.case_id);result={"case_id":a.case_id}
        elif a.command=="add":
            result=ingest(a.db,a.host_id,a.evidence,a.verifier,a.sha256)
        else:
            with database(a.db,readonly=a.command not in ("ioc-add","review")) as db:
                if a.command not in ("ioc-add","review"):db.execute("BEGIN")
                if a.command=="status":result=case_summary(db)
                elif a.command=="events":result=search_events(db,a.host_id,a.event_type,a.start,a.end,a.limit,a.offset)
                elif a.command=="findings":
                    if not 1<=a.limit<=500:raise ValueError("limit must be 1–500")
                    rows=finding_rows(db,a.limit+1,a.offset)
                    result={"findings":rows[:a.limit],"next_offset":a.offset+a.limit if len(rows)>a.limit else None,"limited":case_summary(db)["limited"]}
                elif a.command=="ioc-add":result=add_ioc(db,a.indicator,a.note)
                elif a.command=="ioc-list":result={"iocs":[dict(r) for r in db.execute("SELECT * FROM iocs ORDER BY kind,value")]}
                elif a.command=="review-history":
                    if not HEX.fullmatch(a.finding_id):raise ValueError("invalid finding ID")
                    result={"reviews":[dict(r) for r in db.execute("SELECT * FROM reviews WHERE finding_id=? ORDER BY review_id",(a.finding_id,))]}
                elif a.command=="review":
                    review(db,a.finding_id,a.disposition,a.analyst,a.note);result={"finding_id":a.finding_id,"review_recorded":True}
                else:
                    dest=new_case_output(db,a.output,a.db)
                    result=correlate(db,a.window_seconds,a.include_private_ip,a.source_only)
                    if a.command=="correlate":
                        with exclusive(dest) as f:f.write(encode(result)+"\n")
                    else:
                        from .case_report import write_case_report
                        result=write_case_report(db,dest,result,a.language)
                    print(encode({"output_created":True,"limited":result["limited"]}))
                    return 2 if result["limited"] else 0
        print(encode(result))
        return 2 if result.get("limited") else 0
    except (ValueError,OSError,sqlite3.Error,TimeoutError,RecursionError) as exc:
        print("Case operation failed: "+type(exc).__name__+". Check inputs, case limits, schema, evidence and output paths.",file=sys.stderr);return 1
if __name__=="__main__":raise SystemExit(main())
