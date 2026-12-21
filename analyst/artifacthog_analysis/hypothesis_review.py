"""Offline typed corroboration against additional sealed review evidence.

The analyst selects explicit test criteria. Never execute model text, compare
pseudonyms across export scopes, infer absence, or certify factual correctness.
"""
import datetime as dt
import hashlib
import re
from pathlib import Path
from .ai_review import review_index,verify_review,SCHEMA
from .evidence import open_regular,safe_output,strict_json
from .ai_export import write_json
from .derivatives import seal
from .report import exclusive
from .timeline import timestamp

PLAN="artifacthog.hypothesis_plan/1"
EVENTS={"log_event","windows_event","audit_event","web_event","application_log"}
ENUMS={
    "action":{"ssh_success","ssh_failure","sudo_root","sudo_root_temp","password_changed"},
    "application_kind":{"postgresql","mysql","mariadb","redis","mongodb","rabbitmq","haproxy"},
    "application_level":{"info","warning","error","fatal","debug"},
    "success":{"yes","no"},
    "audit_type":{"SYSCALL","USER_AUTH","USER_LOGIN","USER_START","USER_END","CRED_ACQ","CRED_DISP","SERVICE_START","SERVICE_STOP","AVC"},
}
NUMS={"event_id":2**32-1,"http_status":599,"source_port":65535,"local_port":65535,"remote_port":65535}
def load(path):
    with open_regular(Path(path),cap=1024**2) as f:return strict_json(f.read(1024**2+1))
def file_digest(path):
    with open_regular(Path(path),cap=1024**2) as f:return hashlib.file_digest(f,"sha256").hexdigest()
def predicate(obj):
    if not isinstance(obj,dict) or not 1<=len(obj)<=4:raise ValueError("one to four typed fields required")
    for k,v in obj.items():
        if k in ENUMS and isinstance(v,str) and v in ENUMS[k]:continue
        if k in NUMS and type(v) is int and 0<=v<=NUMS[k]:continue
        raise ValueError("unknown or invalid predicate; no cross-export pseudonyms")
    return obj
def normalized_plan(obj,number):
    if not isinstance(obj,dict) or set(obj)!={"schema","tests"} or obj["schema"]!=PLAN or not isinstance(obj["tests"],list) or not 1<=len(obj["tests"])<=100:raise ValueError("invalid corroboration plan")
    seen=set()
    for test in obj["tests"]:
        keys={"hypothesis_index","event_type","start_utc","end_utc","support","counter","min_count"}
        if not isinstance(test,dict) or set(test)!=keys:raise ValueError("invalid test schema")
        idx=test["hypothesis_index"];n=test["min_count"]
        if type(idx) is not int or not 1<=idx<=number or idx in seen or type(n) is not int or not 1<=n<=1000 or test["event_type"] not in EVENTS:raise ValueError("invalid test scope")
        seen.add(idx);start,end=timestamp(test["start_utc"]),timestamp(test["end_utc"])
        if not start or not end or start>end or (dt.datetime.fromisoformat(end)-dt.datetime.fromisoformat(start)).days>31:raise ValueError("invalid or excessive explicit UTC window")
        support=predicate(test["support"]);counter=predicate(test["counter"]) if test["counter"] is not None else None
        if counter is not None and not any(k in support and support[k]!=v for k,v in counter.items()):raise ValueError("counter must conflict on a selected field")
        yield idx,test["event_type"],start,end,support,counter,n
def corroborate(packet,expected,response,additional,additional_sha,plan,output):
    response_digest=file_digest(response);plan_digest=file_digest(plan)
    primary,index=review_index(packet,expected)
    result=verify_review(packet,expected,response)
    other,new=review_index(additional,additional_sha)
    if primary.sha==other.sha:raise ValueError("additional packet must be distinct")
    tests=list(normalized_plan(load(plan),result["hypotheses"]))
    # Strong anti-double-counting: reject overlapping acquisition digests AND byte-identical artifacts.
    source_set={v["evidence"]["evidence_sha256"] for v in index.values()}
    artifact_set={v["evidence"]["artifact_sha256"] for v in index.values()}
    independent=[];seen=set();excluded=0
    for rid,row in new.items():
        e=row["evidence"];key=(e["artifact_sha256"],e["record"])
        if e["evidence_sha256"] in source_set or e["artifact_sha256"] in artifact_set or key in seen:
            excluded+=1;continue
        seen.add(key);independent.append((rid,row))
    results=[]
    for idx,kind,start,end,support,counter,minimum in tests:
        matches=[];against=[];scanned=0;sup_count=opp_count=0
        for rid,row in independent:
            if row.get("event_type")!=kind or row.get("time_basis")!="source":continue
            stamp=timestamp(row.get("timestamp_utc"))
            if not stamp or not start<=stamp<=end or not isinstance(row.get("fields"),dict):continue
            scanned+=1;fields=row["fields"]
            if all(type(fields.get(k)) is type(v) and fields[k]==v for k,v in support.items()):
                sup_count+=1
                if len(matches)<20:matches.append(rid)
            if counter and all(type(fields.get(k)) is type(v) and fields[k]==v for k,v in counter.items()):
                opp_count+=1
                if len(against)<20:against.append(rid)
        state="mixed_observations" if sup_count>=minimum and opp_count>=minimum else "supporting_observations" if sup_count>=minimum else "counter_observations" if opp_count>=minimum else "insufficient_evidence"
        results.append({"hypothesis_index":idx,"event_type":kind,"start_utc":start,"end_utc":end,"support_predicate":support,"counter_predicate":counter,"minimum_observations":minimum,"status":state,"eligible_source_observations":scanned,"support_count":sup_count,"counter_count":opp_count,"support_evidence_ids":matches,"counter_evidence_ids":against})
    if file_digest(response)!=response_digest or file_digest(plan)!=plan_digest:raise ValueError("review input changed")
    context={"schema":"artifacthog.corroboration/1","response_sha256":response_digest,"plan_sha256":plan_digest,"primary_inventory_sha256":primary.sha,"additional_inventory_sha256":other.sha,"additional_records":len(new),"overlap_excluded":excluded,"eligible_distinct_records":len(independent),"tested_hypotheses":len(results),"untested_hypotheses":result["hypotheses"]-len(results),"results":results,"factual_accuracy_validated":False,"limited":True,"notice":"Distinct content is not necessarily independent provenance. Tests match explicit typed predicates only, not the semantic claim; no cross-packet entity linkage, absence inference, compromise verdict or automated action."}
    for path in (packet,response,additional,plan):target=safe_output(output,path)
    target.mkdir(mode=0o700)
    with exclusive(target/"INCOMPLETE") as f:f.write("Incomplete corroboration output.\n")
    write_json(target/"corroboration.json",context);seal(target)
    return context
