"""Opt-in threat-intelligence and SIEM lookups. No network access from the collector or MCP."""
import argparse
import datetime as dt
import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from .evidence import Evidence, safe_output
from .report import exclusive
from .timeline import build_timeline, timestamp

MAX_INDICATORS=10
MAX_RESPONSE=2*1024**2
MISP_LIMIT=100
SECOPS_LIMIT=500
TYPES={"ip","domain","sha256"}
UDM_ROLES=("principal","target","src")
REGIONS=set("us eu europe africa-south1 asia-east1 asia-northeast1 asia-northeast3 asia-south1 asia-southeast1 asia-southeast2 australia-southeast1 europe-west2 europe-west3 europe-west6 europe-west9 europe-west12 me-central1 me-central2 me-west1 northamerica-northeast2 southamerica-east1".split())

class RemoteFailure(ValueError):
    def __init__(self,status,reason):
        super().__init__(reason)
        self.status=status
        self.reason=reason

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        return None

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00","Z")

def normalized_ip(value,allow_private=False):
    if not isinstance(value,str) or "%" in value:raise ValueError("invalid IP")
    ip=ipaddress.ip_address(value)
    if getattr(ip,"ipv4_mapped",None):ip=ip.ipv4_mapped
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        raise ValueError("special-use IP not permitted")
    if not ip.is_global and not allow_private:raise ValueError("nonpublic IP requires explicit enterprise authorization")
    return str(ip)

def indicator(raw,allow_private=False):
    kind,sep,value=raw.partition(":")
    if not sep or kind not in TYPES or not value or len(value)>253:raise ValueError("use ip:, domain:, or sha256:")
    if kind=="ip": value=normalized_ip(value,allow_private)
    elif kind=="sha256":
        if not re.fullmatch(r"[a-fA-F0-9]{64}",value):raise ValueError("invalid SHA-256")
        value=value.lower()
    else:
        value=value.lower().rstrip(".")
        labels=value.split(".")
        if len(labels)<2 or labels[-1] in {"local","localhost","internal","test","invalid","example","onion","arpa","lan","home","corp"} or not re.fullmatch(r"[a-z][a-z0-9-]*",labels[-1]):
            raise ValueError("public domain required")
        if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label) for label in labels):
            raise ValueError("invalid domain")
    return kind,value

def approved(raw,provider,allow_private=False):
    if not 1<=len(raw)<=MAX_INDICATORS:raise ValueError("provide 1–10 approved indicators")
    if provider=="gti" and allow_private:raise ValueError("private IPs cannot be shared with GTI/VT")
    result=list(dict.fromkeys(indicator(i,allow_private) for i in raw))
    if provider=="secops" and any(k!="ip" for k,v in result):raise ValueError("SecOps pivot supports IPs only")
    return result

def key_from_env(name):
    value=os.environ.get(name,"")
    if not value or len(value)>16384 or any(ord(c)<33 or ord(c)>126 for c in value):raise ValueError("missing or invalid API credential")
    return value

def reject_duplicate(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError("duplicate key")
        result[k]=v
    return result

def reject_constant(_):
    raise ValueError("nonfinite JSON value")

def request_json(url,headers,body=None):
    """No redirects, proxy inheritance, arbitrary auth forwarding or automatic retries."""
    parsed=urllib.parse.urlsplit(url)
    if parsed.scheme!="https" or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise ValueError("HTTPS endpoint required")
    request=urllib.request.Request(url,data=None if body is None else json.dumps(body,separators=(",",":")).encode(),
        headers={"Accept":"application/json","Accept-Encoding":"identity",**headers,
                 **({"Content-Type":"application/json"} if body is not None else {})},
        method="GET" if body is None else "POST")
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(request,timeout=15) as response:
            if response.status!=200:raise RemoteFailure(response.status,"unexpected_response")
            if response.headers.get("Content-Encoding","identity").lower()!="identity":
                raise RemoteFailure(response.status,"unsupported_encoding")
            declared=response.headers.get("Content-Length")
            if declared is not None:
                if not re.fullmatch(r"[0-9]{1,18}",str(declared)):
                    raise RemoteFailure(200,"invalid_content_length")
                declared=int(declared)
                if declared>MAX_RESPONSE:raise RemoteFailure(200,"response_limit")
            deadline=time.monotonic()+30
            chunks=[];size=0
            while True:
                if time.monotonic()>deadline:raise RemoteFailure(response.status,"response_time_limit")
                chunk=response.read1(min(65536,MAX_RESPONSE+1-size))
                if not chunk:break
                size+=len(chunk)
                if size>MAX_RESPONSE:raise RemoteFailure(response.status,"response_limit")
                chunks.append(chunk)
            if declared is not None and size!=declared:raise RemoteFailure(200,"incomplete_response")
            data=b"".join(chunks)
            try:
                obj=json.loads(data,object_pairs_hook=reject_duplicate,parse_constant=reject_constant)
            except (ValueError,UnicodeError,RecursionError):raise RemoteFailure(response.status,"invalid_json") from None
            if not isinstance(obj,dict):raise RemoteFailure(response.status,"invalid_schema")
            return obj,hashlib.sha256(data).hexdigest()
    except urllib.error.HTTPError as error:
        status=error.code;error.close()
        reason={401:"authentication_failed",403:"access_denied",404:"not_found",429:"rate_limited"}.get(status,"http_error")
        raise RemoteFailure(status,reason) from None
    except (OSError,TimeoutError,http.client.HTTPException) as error:
        raise RemoteFailure(None,"transport_failed") from None

def clean(value,limit=128):
    return "".join(c for c in value[:limit] if c.isprintable()) if isinstance(value,str) else None

def uint(value,cap=2**63-1):
    return value if type(value) is int and 0<=value<=cap else None

def number_id(value):
    v=str(value)
    return v if re.fullmatch(r"[0-9]{1,32}",v) else None

def misp_endpoint(base):
    p=urllib.parse.urlsplit(base)
    if p.scheme!="https" or not p.hostname or p.username is not None or p.password is not None or p.query or p.fragment or any(c.isspace() for c in base):
        raise ValueError("provide a trusted MISP HTTPS base URL")
    if not re.fullmatch(r"(?:/[A-Za-z0-9_-]+)*/?",p.path) or not re.fullmatch(r"[A-Za-z0-9.:-]+",p.hostname):
        raise ValueError("invalid MISP base URL")
    if p.port is not None and not 1<=p.port<=65535:raise ValueError("invalid port")
    return base.rstrip("/")+"/attributes/restSearch"

def misp_lookup(items,base,key,transport=request_json):
    url=misp_endpoint(base)
    results=[];limited=False;stopped=False
    for kind,value in items:
        for typ in {"ip":("ip-src","ip-dst"),"domain":("domain","hostname"),"sha256":("sha256",)}[kind]:
            record={"kind":kind,"indicator":value,"misp_type":typ}
            if stopped:
                results.append({**record,"status":"not_attempted"});continue
            try:
                obj,digest=transport(url,{"Authorization":key},{"returnFormat":"json","value":value,"type":typ,"page":1,"limit":MISP_LIMIT})
                response=obj.get("response",obj)
                attrs=response.get("Attribute") if isinstance(response,dict) else None
                if not isinstance(attrs,list):raise RemoteFailure(200,"invalid_schema")
                hit=[];bad=False;seen=set()
                for a in attrs[:MISP_LIMIT]:
                    if not isinstance(a,dict):bad=True;continue
                    if a.get("deleted") in (True,1,"1"):continue
                    try:actual=indicator(kind+":"+str(a.get("value","")),True)
                    except ValueError:bad=True;continue
                    if actual!=(kind,value) or a.get("type")!=typ:continue
                    aid,eid=number_id(a.get("id")),number_id(a.get("event_id"))
                    if aid is None or eid is None:bad=True;continue
                    if (aid,eid) in seen:continue
                    seen.add((aid,eid))
                    flag=a.get("to_ids")
                    hit.append({"attribute_id":aid,"event_id":eid,"to_ids":True if flag in (True,1,"1") else False if flag in (False,0,"0") else None})
                partial=bad or len(attrs)>=MISP_LIMIT
                limited|=partial
                results.append({**record,"status":"partial" if partial else ("matched" if hit else "no_match"),
                    "matches":hit,"response_sha256":digest})
            except RemoteFailure as error:
                limited=True;results.append({**record,"status":error.reason,"http_status":error.status})
                stopped=error.status in (401,403,429) or error.status is None or (error.status is not None and error.status>=500)
    return results,limited

def gti_lookup(items,key,transport=request_json,include_context=False):
    results=[];limited=False;stopped=False
    for kind,value in items:
        record={"kind":kind,"indicator":value}
        if stopped:results.append({**record,"status":"not_attempted"});continue
        resource={"ip":"ip_addresses","domain":"domains","sha256":"files"}[kind]
        try:
            url="https://www.virustotal.com/api/v3/"+resource+"/"+urllib.parse.quote(value,safe="")
            headers={"x-apikey":key,"x-tool":"ArtifactHog"}
            obj,digest=transport(url,headers)
            data=obj.get("data")
            if not isinstance(data,dict) or not isinstance(data.get("attributes"),dict):raise RemoteFailure(200,"invalid_schema")
            if "type" in data and data["type"]!={"ip":"ip_address","domain":"domain","sha256":"file"}[kind]:
                raise RemoteFailure(200,"invalid_schema")
            attrs=data["attributes"]
            identifier=data.get("id")
            try:actual=indicator(kind+":"+str(identifier),False)
            except ValueError:raise RemoteFailure(200,"invalid_schema") from None
            if actual!=(kind,value):raise RemoteFailure(200,"indicator_mismatch")
            stats=attrs.get("last_analysis_stats")
            stats={k:uint(stats.get(k),100000) for k in ("malicious","suspicious","undetected","harmless","timeout","failure","type-unsupported","confirmed-timeout") if uint(stats.get(k),100000) is not None} if isinstance(stats,dict) else {}
            assessment=attrs.get("gti_assessment")
            selected={}
            if isinstance(assessment,dict):
                for keyname,prefix in (("verdict","VERDICT_"),("severity","SEVERITY_")):
                    item=assessment.get(keyname)
                    label=item.get("value") if isinstance(item,dict) else None
                    if isinstance(label,str) and re.fullmatch(prefix+r"[A-Z_]{1,32}",label):selected[keyname]=label
                score=assessment.get("threat_score")
                if isinstance(score,dict):score=score.get("value")
                if uint(score,100) is not None:selected["threat_score"]=score
            available=bool(stats or selected)
            limited|=not available
            entry={**record,"status":"found" if available else "reputation_unavailable","reputation_available":available,"last_analysis_stats":stats,"last_analysis_date":uint(attrs.get("last_analysis_date")),
                "gti_assessment":selected or None,"response_sha256":digest}
            results.append(entry)
            if include_context:
                try:
                    context,context_digest=transport(url+"/associations?limit=20",headers)
                    objects=context.get("data")
                    if not isinstance(objects,list):raise RemoteFailure(200,"invalid_schema")
                    links=context.get("links",{})
                    partial=len(objects)>=20 or (isinstance(links,dict) and bool(links.get("next")))
                    associations=[]
                    for item in objects[:20]:
                        if not isinstance(item,dict) or not isinstance(item.get("attributes"),dict):partial=True;continue
                        attributes=item["attributes"]
                        origin=attributes.get("origin")
                        associations.append({"id":clean(item.get("id"),128),
                            "collection_type":clean(attributes.get("collection_type",item.get("collection_type"))),
                            "name":clean(attributes.get("name",attributes.get("title")),256),
                            "origin":origin if origin in ("Google Threat Intelligence","Partner","Crowdsourced") else None,
                            "gti_curated":origin=="Google Threat Intelligence"})
                    limited|=partial
                    entry["associations"]={"status":"partial" if partial else "complete","objects":associations,
                        "response_sha256":context_digest}
                except RemoteFailure as error:
                    limited=True;entry["associations"]={"status":error.reason,"http_status":error.status}
                    stopped=error.status in (401,403,429) or error.status is None or (error.status is not None and error.status>=500)
        except RemoteFailure as error:
            if error.status!=404:limited=True
            results.append({**record,"status":error.reason,"http_status":error.status})
            stopped=error.status in (401,403,429) or error.status is None or (error.status is not None and error.status>=500)
    return results,limited

def secops_endpoint(project,region,instance):
    if region not in REGIONS or not re.fullmatch(r"(?:[a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]{1,20})",project) or not re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}",instance):
        raise ValueError("invalid region, project or UUID instance")
    return f"https://{region}-chronicle.googleapis.com/v1/projects/{project}/locations/{region}/instances/{instance}:udmSearch"

def time_range(start,end):
    a=timestamp(start);b=timestamp(end)
    if not a or not b:raise ValueError("explicit timezone required")
    x=dt.datetime.fromisoformat(a.replace("Z","+00:00"))
    y=dt.datetime.fromisoformat(b.replace("Z","+00:00"))
    if not dt.timedelta(0)<y-x<=dt.timedelta(days=7):raise ValueError("time interval must be between zero and seven days")
    return a,b

def secops_lookup(items,project,region,instance,start,end,limit,key,transport=request_json):
    url=secops_endpoint(project,region,instance)
    start,end=time_range(start,end)
    if type(limit) is not int or not 1<=limit<=SECOPS_LIMIT:raise ValueError("invalid event limit")
    if not items or any(kind!="ip" for kind,_ in items):raise ValueError("IP indicators required")
    values={normalized_ip(value,True) for _,value in items}
    query="("+" OR ".join(f'{role}.ip = "{value}"' for value in sorted(values) for role in UDM_ROLES)+")"
    url+="?"+urllib.parse.urlencode({"query":query,"timeRange.startTime":start,"timeRange.endTime":end,"limit":limit,"queryDialect":"YL2"})
    try:
        obj,digest=transport(url,{"Authorization":"Bearer "+key})
        if set(obj)-{"events","moreDataAvailable","stats"} or ("stats" in obj and not isinstance(obj["stats"],dict)):
            raise RemoteFailure(200,"invalid_schema")
        if "events" not in obj and obj.get("stats"):
            raise RemoteFailure(200,"invalid_schema")
        events=obj.get("events",[])
        if not isinstance(events,list) or ("moreDataAvailable" in obj and type(obj["moreDataAvailable"]) is not bool):
            raise RemoteFailure(200,"invalid_schema")
        results=[];omitted=max(0,len(events)-limit)
        for ev in events[:limit]:
            if not isinstance(ev,dict) or not isinstance(ev.get("udm",ev),dict):omitted+=1;continue
            udm=ev.get("udm",ev);meta=udm.get("metadata")
            if not isinstance(meta,dict):omitted+=1;continue
            matched=[]
            for role in UDM_ROLES:
                noun=udm.get(role)
                if not isinstance(noun,dict):continue
                ips=noun.get("ip",[])
                if isinstance(ips,str):ips=[ips]
                if not isinstance(ips,list):continue
                for ip in ips[:100]:
                    try:actual=normalized_ip(ip,True)
                    except ValueError:continue
                    if actual in values and {"role":role,"ip":actual} not in matched:matched.append({"role":role,"ip":actual})
            ts=timestamp(meta.get("eventTimestamp"))
            if not matched or not ts or not start<=ts<end:omitted+=1;continue
            results.append({"event_timestamp":ts,"event_type":clean(meta.get("eventType")),
                "event_id":clean(meta.get("id"),256),"product":clean(meta.get("productName")),"matched_indicators":matched})
        partial=bool(obj.get("moreDataAvailable")) or len(events)>=limit or omitted>0
        return {"status":"partial" if partial else "complete","events":results,"remote_event_count":len(events),
                "omitted":omitted,"response_sha256":digest,"start":start,"end":end},partial
    except RemoteFailure as error:
        return {"status":error.reason,"http_status":error.status,"events":[],"start":start,"end":end},True

def case_candidates(timeline,include_private=False,selected=None):
    candidates={};omitted=0;limited=False
    for event in timeline["events"]:
        for field in ("local_address","remote_address"):
            val=event["fields"].get(field)
            if not val:continue
            try:value=normalized_ip(val,include_private)
            except ValueError:omitted+=1;continue
            if selected is not None and value not in selected:continue
            if value not in candidates and len(candidates)>=1000:limited=True;continue
            row=candidates.setdefault(value,{"kind":"ip","indicator":value,"observations":0,"references":[]})
            row["observations"]+=1
            if len(row["references"])<20:row["references"].append({"event_id":event["id"],"observed_field":field,"source":event["source"]})
            else:limited=True
    return {"evidence_sha256":timeline["evidence_sha256"],"candidates":sorted(candidates.values(),key=lambda x:x["indicator"]),
            "omitted_noneligible_observations":omitted,"limited":limited or timeline["analysis_limited"] or timeline.get("collection_limited",False)}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="provider",required=True)
    from . import microsoft
    for name in ("plan","misp","gti","secops","sentinel","defender"):
        cmd=sub.add_parser(name)
        cmd.add_argument("--evidence",required=name=="plan");cmd.add_argument("--verifier",required=name=="plan")
        cmd.add_argument("--sha256");cmd.add_argument("--output",required=True)
        cmd.add_argument("--allow-private-ip",action="store_true")
        if name!="plan":
            choices=cmd.add_mutually_exclusive_group(required=True)
            choices.add_argument("--indicator",action="append")
            choices.add_argument("--indicator-file",help="operator-reviewed UTF-8 lines, one typed indicator per line")
            cmd.add_argument("--allow-network",action="store_true")
            cmd.add_argument("--approve-indicators",action="store_true")
        if name=="misp":cmd.add_argument("--misp-url",required=True)
        if name=="gti":
            cmd.add_argument("--acknowledge-shared-dataset",action="store_true")
            cmd.add_argument("--include-gti-context",action="store_true")
        if name=="secops":
            cmd.add_argument("--project",required=True);cmd.add_argument("--region",required=True);cmd.add_argument("--instance",required=True)
            cmd.add_argument("--start",required=True);cmd.add_argument("--end",required=True);cmd.add_argument("--limit",type=int,default=200)
        if name in microsoft.TEMPLATES:
            cmd.add_argument("--table",choices=microsoft.TEMPLATES[name],default=microsoft.DEFAULTS[name])
            cmd.add_argument("--start",required=True);cmd.add_argument("--end",required=True);cmd.add_argument("--limit",type=int,default=200)
            if name=="sentinel":cmd.add_argument("--workspace",required=True)
    a=p.parse_args(argv)
    try:
        if bool(a.evidence)!=bool(a.verifier) or (a.sha256 and not a.evidence):raise ValueError("evidence and verifier must be provided together")
        from pathlib import Path
        output=safe_output(a.output,a.evidence) if a.evidence else Path(a.output).absolute()
        if output.exists() or output.is_symlink() or not output.parent.is_dir():raise ValueError("new output file required")
        items=[]
        if a.provider!="plan":
            if not (a.allow_network and a.approve_indicators):raise ValueError("explicit network and indicator consent required")
            if a.provider=="gti" and not a.acknowledge_shared_dataset:raise ValueError("explicit GTI shared dataset acknowledgment required")
            raw=a.indicator
            if a.indicator_file:
                with open(a.indicator_file,"rb") as f:raw_bytes=f.read(4097)
                if len(raw_bytes)>4096:raise ValueError("indicator file too large")
                raw=[line.strip() for line in raw_bytes.decode("utf-8").splitlines() if line.strip()]
            items=approved(raw,a.provider,a.allow_private_ip)
        references=None
        if a.evidence:
            with Evidence(a.evidence,a.verifier,a.sha256) as evidence:
                references=case_candidates(build_timeline(evidence),a.allow_private_ip,
                    {v for k,v in items if k=="ip"} if a.provider!="plan" else None)
        result={"schema":"artifacthog.integrations/1","provider":a.provider,"created_utc":now(),"case_references":references}
        limited=bool(references and references["limited"])
        if a.provider=="plan":
            result["limitation"]="Local proposal only; manually approve selected indicators before any network lookup."
        elif a.provider=="misp":
            result["target"]=misp_endpoint(a.misp_url)
            data,partial=misp_lookup(items,a.misp_url,key_from_env("ARTIFACTHOG_MISP_API_KEY"));limited|=partial;result["results"]=data
        elif a.provider=="gti":
            result["target"]="https://www.virustotal.com/api/v3/"
            data,partial=gti_lookup(items,key_from_env("ARTIFACTHOG_GTI_API_KEY"),include_context=a.include_gti_context);limited|=partial;result["results"]=data
        elif a.provider in microsoft.TEMPLATES:
            workspace=getattr(a,"workspace",None)
            result["target"]=microsoft.endpoint(a.provider,workspace)
            data,partial=microsoft.lookup(a.provider,a.table,items,a.start,a.end,a.limit,key_from_env(microsoft.TOKENS[a.provider]),workspace=workspace,allow_private=a.allow_private_ip);limited|=partial;result["results"]=data
        else:
            result["target"]=secops_endpoint(a.project,a.region,a.instance)
            data,partial=secops_lookup(items,a.project,a.region,a.instance,a.start,a.end,a.limit,key_from_env("ARTIFACTHOG_SECOPS_TOKEN"));limited|=partial;result["results"]=data
        result["limited"]=limited
        result["completed_utc"]=now()
        if a.provider!="plan":
            result["approved_indicators"]=[{"kind":k,"indicator":v} for k,v in items]
            result["limitation"]="External intelligence and SIEM results are untrusted investigative leads, not proof of compromise or completeness. No raw evidence transmitted."
        with exclusive(output) as out:json.dump(result,out,ensure_ascii=True,indent=2);out.write("\n")
        return 2 if limited else 0
    except (ValueError,OSError,TimeoutError,RecursionError,TypeError) as exc:
        # Never echo credential/URL/indicator from transport exceptions.
        print("Integration operation failed: "+type(exc).__name__+". Check authorization flags, inputs and output path.",file=sys.stderr)
        return 1
if __name__=="__main__":raise SystemExit(main())
