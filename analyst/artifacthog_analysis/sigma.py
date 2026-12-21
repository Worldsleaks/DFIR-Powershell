"""Bounded local Sigma subset, with explicit unsupported outcomes and rule-declared ATT&CK tags."""
import fnmatch
import hashlib
import ipaddress
import re
import uuid
from collections import Counter
from pathlib import Path

FIELDS={"Image":"image","ParentImage":"parent_image","EventID":"event_id","EventRecordID":"record_id","Channel":"channel",
        "Provider_Name":"provider","DestinationIp":"destination_ip","DestinationPort":"destination_port",
        "SourceIp":"source_ip","SourcePort":"source_port","LocalAddress":"local_address","RemoteAddress":"remote_address",
        "LocalPort":"local_port","RemotePort":"remote_port","ProcessId":"event_pid","ParentProcessId":"event_ppid",
        "TargetFilename":"target_filename","LogonType":"logon_type","ProcessName":"process_name","Level":"level",
        "Protocol":"protocol","AuthenticationPackageName":"authentication_package","Status":"status_code","SubStatus":"substatus_code",
        "LogonProcessName":"logon_process"}
NUMERIC={"EventID","EventRecordID","DestinationPort","SourcePort","LocalPort","RemotePort","ProcessId","ParentProcessId","LogonType","Level"}
IP_FIELDS={"DestinationIp","SourceIp","LocalAddress","RemoteAddress"}
MAX_RULES=50
TACTICS=set("reconnaissance resource_development initial_access execution persistence privilege_escalation defense_evasion credential_access discovery lateral_movement collection command_and_control exfiltration impact".split())
CHANNELS={"security":"security","sysmon":"microsoft-windows-sysmon/operational","system":"system","application":"application",
          "powershell":"microsoft-windows-powershell/operational","taskscheduler":"microsoft-windows-taskscheduler/operational"}
# These are explicit event/channel maps, not inference from arbitrary event text.
CATEGORIES={"process_creation":{("security",4688),("microsoft-windows-sysmon/operational",1)},
            "process_termination":{("security",4689),("microsoft-windows-sysmon/operational",5)},
            "file_event":{("microsoft-windows-sysmon/operational",11)},
            "file_delete":{("microsoft-windows-sysmon/operational",23),("microsoft-windows-sysmon/operational",26)},
            "logon":{("security",4624),("security",4625)}}

def load_rule(path,with_digest=False):
    import yaml
    with Path(path).open("rb") as f:data=f.read(131073)
    if len(data)>131072:raise ValueError("rule exceeds byte limit")
    for i,token in enumerate(yaml.scan(data)):
        if i>5000 or isinstance(token,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken,yaml.tokens.TagToken)):
            raise ValueError("unsupported YAML alias, tag or token count")
    class Loader(yaml.SafeLoader):pass
    def mapping(loader,node):
        result={}
        for k,v in loader.construct_pairs(node):
            if not isinstance(k,str) or k in result:raise ValueError("duplicate or nontext key")
            result[k]=v
        return result
    Loader.add_constructor("tag:yaml.org,2002:map",mapping)
    rule=yaml.load(data,Loader=Loader)
    return (rule,hashlib.sha256(data).hexdigest()) if with_digest else rule

def wildcard(value,mode,cased):
    # Convert Sigma escapes to literal fnmatch tokens; brackets are literal in Sigma.
    if not cased:value=value.casefold()
    out=[];i=0
    while i<len(value):
        ch=value[i];i+=1
        if ch=="\\" and i<len(value) and value[i] in "*?\\":
            ch=value[i];i+=1
            out.append({"*":"[*]","?":"[?]","\\":"\\"}[ch])
        else:out.append("[[]" if ch=="[" else ch)
    pattern="".join(out)
    if mode in {"contains","endswith"}:pattern="*"+pattern
    if mode in {"contains","startswith"}:pattern+="*"
    return lambda v:fnmatch.fnmatchcase(v if cased else v.casefold(),pattern)

def get_field(fields,field):
    v=fields.get(FIELDS[field])
    if v is None and field in ("ProcessId","ParentProcessId"):
        v=fields.get("pid" if field=="ProcessId" else "ppid")
    if v is None and field=="ProcessName":v=fields.get("name")
    return v

def tri_all(values):
    unknown = False
    for value in values:
        if value is False: return False
        if value is None: unknown = True
    return None if unknown else True

def tri_any(values):
    unknown = False
    for value in values:
        if value is True: return True
        if value is None: unknown = True
    return None if unknown else False

def tri_not(value):
    return None if value is None else not value

def compile_field(key,vals):
    field,*mods=key.split("|")
    allowed={"contains","startswith","endswith","all","cased","cidr","gt","gte","lt","lte","fieldref"}
    modes=set(mods)-{"all","cased"}
    if field not in FIELDS or len(set(mods))!=len(mods) or set(mods)-allowed or len(modes)>1:
        raise ValueError("unsupported field or modifier")
    vals=vals if isinstance(vals,list) else [vals]
    if not 1<=len(vals)<=20 or any(type(v) not in (str,int) or len(str(v))>256 for v in vals):raise ValueError("unsupported value")
    mode=next(iter(modes),"exact");cased="cased" in mods
    if mode=="cidr":
        if field not in IP_FIELDS or cased or any(not isinstance(v,str) or "/" not in v for v in vals):raise ValueError("invalid CIDR")
        networks=[ipaddress.ip_network(v,strict=False) for v in vals]
        def match(actual,network):
            try:return ipaddress.ip_address(actual) in network
            except (ValueError,TypeError):return False
        tests=[lambda actual,fields,network=network:match(actual,network) for network in networks]
    elif mode in {"gt","gte","lt","lte"}:
        if field not in NUMERIC or cased or any(type(v) is not int or not -(2**63)<=v<2**63 for v in vals):raise ValueError("invalid numeric modifier")
        import operator
        op={"gt":operator.gt,"gte":operator.ge,"lt":operator.lt,"lte":operator.le}[mode]
        tests=[lambda actual,fields,v=v:type(actual) is int and op(actual,v) for v in vals]
    elif mode=="fieldref":
        if any(not isinstance(v,str) or v not in FIELDS for v in vals):raise ValueError("unknown field reference")
        def compare(a,b):
            if a is None or b is None or a=="" or b=="" or type(a)!=type(b):return None
            if type(a) is str:return a==b if cased else a.casefold()==b.casefold()
            return a==b
        tests=[lambda actual,fields,v=v:compare(actual,get_field(fields,v)) for v in vals]
    else:
        if mode!="exact" and any(not isinstance(v,str) for v in vals):raise ValueError("string modifier requires strings")
        funcs=[wildcard(str(v),mode,cased) for v in vals]
        tests=[lambda actual,fields,fn=fn:fn(str(actual)) for fn in funcs]
    def predicate(fields):
        actual=get_field(fields,field)
        if actual is None or actual=="":return None
        return (tri_all if "all" in mods else tri_any)(test(actual,fields) for test in tests)
    return predicate

def condition_parser(cond,selections):
    if not isinstance(cond,str) or not 1<=len(cond)<=256 or not re.fullmatch(r"[a-zA-Z0-9_*() ]+",cond):raise ValueError("unsupported condition")
    tokens=re.findall(r"[a-zA-Z0-9_*]+|[()]",cond);i=0
    def atom():
        nonlocal i
        if i>=len(tokens):raise ValueError("incomplete condition")
        tok=tokens[i];i+=1
        if tok=="not":
            p=atom();return lambda f:tri_not(p(f))
        if tok=="(":
            p=expr("or",lambda:expr("and",atom))
            if i>=len(tokens) or tokens[i]!=")":raise ValueError("unbalanced condition")
            i+=1;return p
        if tok in ("1","all") and i<len(tokens) and tokens[i]=="of":
            i+=1
            if i>=len(tokens):raise ValueError("missing selection pattern")
            pattern=tokens[i];i+=1
            if pattern=="them":names=[k for k in selections if not k.startswith("_")]
            elif re.fullmatch(r"[A-Za-z0-9_]*\*[A-Za-z0-9_*]*",pattern):names=[k for k in selections if fnmatch.fnmatchcase(k,pattern)]
            elif pattern in selections:names=[pattern]
            else:raise ValueError("invalid selection pattern")
            if not names:raise ValueError("selection pattern matches nothing")
            predicates=[selections[k] for k in names]
            return lambda f:(tri_all if tok=="all" else tri_any)(p(f) for p in predicates)
        if tok not in selections:raise ValueError("unsupported condition token")
        return selections[tok]
    def expr(op,sub):
        nonlocal i
        operands=[sub()]
        while i<len(tokens) and tokens[i]==op:
            i+=1;operands.append(sub())
        return lambda f:(tri_all if op=="and" else tri_any)(p(f) for p in operands)
    pred=expr("or",lambda:expr("and",atom))
    if i!=len(tokens):raise ValueError("unsupported trailing condition")
    return pred

def compile_rule(rule):
    if not isinstance(rule,dict) or not isinstance(rule.get("title"),str) or "correlation" in rule or "filter" in rule:raise ValueError("invalid or unsupported rule")
    source=rule.get("logsource")
    if not isinstance(source,dict) or set(source)-{"product","category","service","definition"}:raise ValueError("unsupported logsource")
    product,category,service=(source.get(k) for k in ("product","category","service"))
    if product not in {"windows","linux"} or category not in {None,"process_snapshot","network_connection",*CATEGORIES} or service not in {None,*CHANNELS} or not (category or service):
        raise ValueError("unsupported logsource")
    if (product=="linux" and (service or category in CATEGORIES)) or (category and service):raise ValueError("unsupported logsource combination")
    detection=rule.get("detection")
    if not isinstance(detection,dict) or not 2<=len(detection)<=20:raise ValueError("invalid detection")
    selections={}
    for name,value in detection.items():
        if name=="condition":continue
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*",name) or name in {"and","or","not","of","all","them"}:raise ValueError("invalid selection name")
        items=value if isinstance(value,list) else [value]
        if not 1<=len(items)<=10:raise ValueError("selection bound")
        predicates=[]
        for mapping in items:
            if not isinstance(mapping,dict) or not 1<=len(mapping)<=15:raise ValueError("unsupported selection")
            tests=[compile_field(key,vals) for key,vals in mapping.items()]
            predicates.append(lambda f,tests=tests:tri_all(test(f) for test in tests))
        selections[name]=lambda f,predicates=predicates:tri_any(p(f) for p in predicates)
    conditions=detection.get("condition")
    conditions=conditions if isinstance(conditions,list) else [conditions]
    if not 1<=len(conditions)<=5:raise ValueError("invalid condition list")
    preds=[condition_parser(cond,selections) for cond in conditions]
    def eligible(event,platform):
        if platform.lower()!=product:return False
        f=event["fields"];kind=event["type"];channel=f.get("channel","").lower();eid=f.get("event_id")
        if category in CATEGORIES and not (kind=="windows_event" and (channel,eid) in CATEGORIES[category]):return False
        if category=="process_snapshot" and kind!="process":return False
        if category=="network_connection" and not (kind=="network_connection" or (kind=="windows_event" and channel=="microsoft-windows-sysmon/operational" and eid==3)):return False
        if service and (kind!="windows_event" or channel!=CHANNELS[service]):return False
        return True
    def matches(event,platform):
        if not eligible(event,platform):return False
        return tri_any(pred(event["fields"]) for pred in preds)
    matches.eligible=eligible
    return matches

def attack_tags(rule):
    tags=rule.get("tags",[])
    if not isinstance(tags,list):return [],[]
    techniques=set();tactics=set()
    for tag in tags[:100]:
        if not isinstance(tag,str):continue
        name=tag.lower()
        if re.fullmatch(r"attack\.t[0-9]{4}(?:\.[0-9]{3})?",name):techniques.add(name[7:].upper())
        elif name.startswith("attack.") and name[7:].replace("-","_") in TACTICS:tactics.add(name[7:].replace("-","_"))
    return sorted(techniques),sorted(tactics)

def evaluate(timeline,paths):
    import yaml
    if not 1<=len(paths)<=MAX_RULES:raise ValueError("provide 1–50 rule files")
    matches=[];unsupported=[];limited=False;budget=200000;rules=[]
    technique_hits=Counter();tactic_hits=Counter()
    for i,path in enumerate(paths):
        try:
            rule,digest=load_rule(path,with_digest=True);pred=compile_rule(rule)
        except (ValueError,TypeError,yaml.YAMLError,RecursionError) as e:
            unsupported.append({"rule_index":i+1,"reason":"unsupported or invalid rule syntax/logsource/fields"});continue
        techniques,tactics=attack_tags(rule)
        try:rule_id=str(uuid.UUID(str(rule.get("id"))))
        except (ValueError,TypeError,AttributeError):rule_id=None
        metadata={"rule_index":i+1,"rule_sha256":digest,"rule_id":rule_id,"title":rule["title"][:256],
            "level":rule.get("level") if rule.get("level") in ("informational","low","medium","high","critical") else None,
            "attack_techniques":techniques,"attack_tactics":tactics}
        stats={"evaluated_events":0,"eligible_events":0,"unknown_events":0,"matched_events":0}
        rules.append({**metadata,"evaluation":stats})
        for event in timeline["events"]:
            if budget<=0 or len(matches)>=5000:limited=True;break
            budget-=1
            stats["evaluated_events"]+=1
            if not pred.eligible(event,timeline["platform"]):continue
            stats["eligible_events"]+=1
            outcome=pred(event,timeline["platform"])
            if outcome is None:stats["unknown_events"]+=1
            if outcome is True:
                stats["matched_events"]+=1
                matches.append({**metadata,"event_id":event["id"],"source":event["source"]})
                technique_hits.update(techniques);tactic_hits.update(tactics)
        if limited:break
    return {"schema":"artifacthog.sigma/1","evidence_sha256":timeline["evidence_sha256"],"matches":matches,"rules":rules,
        "attack_summary":{"technique_match_counts":dict(sorted(technique_hits.items())),"tactic_match_counts":dict(sorted(tactic_hits.items()))},
        "unsupported_rules":unsupported,"limited":limited or timeline["analysis_limited"] or timeline.get("collection_limited",False) or any(r["evaluation"]["unknown_events"] for r in rules),
        "limitation":"Restricted local Sigma subset; ATT&CK tags are rule-declared (not independently validated); missing fields propagate unknown through negation and quantifiers; only definite matches are emitted."}
