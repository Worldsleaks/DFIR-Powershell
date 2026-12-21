"""Enrich verified network observations with an operator-provided MISP JSON export."""
import ipaddress
import hashlib
from .evidence import strict_json, open_regular

MAX_EXPORT=16*1024**2
def indicators(data):
    obj=strict_json(data)
    if isinstance(obj,dict):obj=obj.get("response",obj)
    entries=obj if isinstance(obj,list) else [obj]
    for entry in entries:
        if not isinstance(entry,dict):raise ValueError("invalid MISP export")
        event=entry.get("Event",entry)
        if not isinstance(event,dict):raise ValueError("invalid MISP event")
        attrs=event.get("Attribute")
        if attrs is None and "type" in event:attrs=[event]
        if not isinstance(attrs,list):raise ValueError("unsupported MISP export structure")
        for a in attrs:
            if not isinstance(a,dict):raise ValueError("invalid MISP attribute")
            yield a,event.get("id")

def enrich(timeline,path):
    candidates={}
    for e in timeline["events"]:
        for field in ("local_address","remote_address"):
            value=e["fields"].get(field)
            if value:
                try:value=str(ipaddress.ip_address(value))
                except ValueError:continue
                if value not in candidates and len(candidates)>=10000:raise ValueError("candidate IP limit reached")
                candidates.setdefault(value,[]).append((e,field))
    hits=[];seen=set();limited=False;scanned=0
    with open_regular(path,cap=MAX_EXPORT) as f:data=f.read(MAX_EXPORT+1)
    if len(data)>MAX_EXPORT:raise ValueError("MISP export exceeds 16 MiB")
    for a,event_id in indicators(data):
        scanned+=1
        if scanned>100000 or len(hits)>=5000:limited=True;break
        typ=a.get("type")
        if typ not in ("ip-src","ip-dst") or a.get("deleted") in (True,1,"1"):continue
        try:
            if not isinstance(a.get("value"),str):raise ValueError()
            value=str(ipaddress.ip_address(a["value"]))
        except (ValueError,TypeError):continue
        for e,field in candidates.get(value,[]):
            attribute_id=str(a.get("id",""))[:80];eid=str(a.get("event_id",event_id) or "")[:80]
            key=(e["id"],field,typ,value,attribute_id,eid)
            if key in seen:continue
            if len(hits)>=5000:limited=True;break
            seen.add(key)
            hits.append({"event_id":e["id"],"observed_field":field,"indicator_type":typ,"indicator":value,
                "misp_attribute_id":attribute_id,"misp_event_id":eid,"to_ids":a.get("to_ids") in (True,1,"1"),
                "source":e["source"]})
    return {"schema":"artifacthog.misp/1","evidence_sha256":timeline["evidence_sha256"],"matches":hits,
            "misp_export_sha256":hashlib.sha256(data).hexdigest(),"attributes_scanned":min(scanned,100000),"limited":limited or timeline["analysis_limited"] or timeline.get("collection_limited",False),
            "limitation":"Offline exact IP matches, including local/remote role ambiguity; no live MISP queries or attribution."}
