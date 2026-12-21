"""Offline restricted Sigma evaluator. Unsupported rules are explicitly reported."""
import re
import fnmatch
from pathlib import Path

FIELDS={"Image":"image","ParentImage":"parent_image","EventID":"event_id","Channel":"channel",
        "Provider_Name":"provider","DestinationIp":"remote_address","DestinationPort":"remote_port",
        "SourceIp":"local_address","SourcePort":"local_port","ProcessId":"event_pid","TargetFilename":"target_filename",
        "LogonType":"logon_type","ProcessName":"name"}
MAX_RULES=50

def load_rule(path):
    import yaml
    with Path(path).open("rb") as f: data=f.read(131073)
    if len(data)>131072: raise ValueError("rule exceeds byte limit")
    for i,token in enumerate(yaml.scan(data)):
        if i>5000 or isinstance(token,(yaml.tokens.AliasToken,yaml.tokens.AnchorToken,yaml.tokens.TagToken)):
            raise ValueError("unsupported YAML alias, tag or token count")
    class Loader(yaml.SafeLoader): pass
    def mapping(loader,node):
        pairs=loader.construct_pairs(node)
        result={}
        for k,v in pairs:
            if not isinstance(k,str) or k in result: raise ValueError("duplicate or nontext key")
            result[k]=v
        return result
    Loader.add_constructor("tag:yaml.org,2002:map",mapping)
    return yaml.load(data,Loader=Loader)

def compile_rule(rule):
    if not isinstance(rule,dict) or not isinstance(rule.get("title"),str): raise ValueError("invalid rule")
    source=rule.get("logsource")
    if not isinstance(source,dict) or set(source)-{"product","category","service","definition"}: raise ValueError("unsupported logsource")
    product,category,service=(source.get(k) for k in ("product","category","service"))
    if product not in {"windows","linux"} or category not in {None,"process_creation","process_snapshot","network_connection"} or service not in {None,"security","sysmon","system","application"} or not (category or service):
        raise ValueError("unsupported logsource")
    if (product=="linux" and (service or category=="process_creation")) or (category and service):
        raise ValueError("unsupported logsource combination")
    detection=rule.get("detection")
    if not isinstance(detection,dict) or not 2<=len(detection)<=20: raise ValueError("invalid detection")
    cond=detection.get("condition")
    if not isinstance(cond,str) or len(cond)>256 or not re.fullmatch(r"[a-zA-Z0-9_() ]+",cond): raise ValueError("unsupported condition")
    def selector(mapping):
        if not isinstance(mapping,dict) or not 1<=len(mapping)<=15: raise ValueError("unsupported selection")
        tests=[]
        for key,vals in mapping.items():
            field,*mods=key.split("|")
            if field not in FIELDS or len(set(mods))!=len(mods) or set(mods)-{"contains","startswith","endswith","all"} or len(set(mods)-{"all"})>1:
                raise ValueError("unsupported field or modifier")
            vals=vals if isinstance(vals,list) else [vals]
            if not 1<=len(vals)<=20 or any(type(v) not in (str,int) or len(str(v))>256 for v in vals): raise ValueError("unsupported value")
            mode=next((m for m in mods if m!="all"),"exact")
            def predicate(fields,field=field,vals=vals,mode=mode,all_values="all" in mods):
                actual=fields.get(FIELDS[field])
                if actual is None: return False
                actual=str(actual).casefold()
                def match(v):
                    v=str(v).casefold()
                    if mode=="contains": return v in actual
                    if mode=="startswith": return actual.startswith(v)
                    if mode=="endswith": return actual.endswith(v)
                    return fnmatch.fnmatchcase(actual,v.replace("[","[[]"))
                return (all if all_values else any)(match(v) for v in vals)
            if any(r"\*" in str(v) or r"\?" in str(v) or (mode!="exact" and ("*" in str(v) or "?" in str(v))) for v in vals):
                raise ValueError("unsupported wildcard escaping or modifier")
            tests.append(predicate)
        return lambda fields: all(test(fields) for test in tests)
    selections={}
    for name,value in detection.items():
        if name=="condition": continue
        if not re.fullmatch(r"[a-zA-Z0-9_]+",name) or name in {"and","or","not"}: raise ValueError("invalid selection name")
        items=value if isinstance(value,list) else [value]
        if not 1<=len(items)<=10: raise ValueError("selection bound")
        predicates=[selector(item) for item in items]
        selections[name]=lambda f,predicates=predicates:any(p(f) for p in predicates)
    tokens=re.findall(r"[a-zA-Z0-9_]+|[()]",cond); i=0
    def atom():
        nonlocal i
        if i>=len(tokens): raise ValueError("incomplete condition")
        tok=tokens[i];i+=1
        if tok=="not":
            p=atom();return lambda f:not p(f)
        if tok=="(":
            p=expr("or",lambda:expr("and",atom))
            if i>=len(tokens) or tokens[i]!=")": raise ValueError("unbalanced condition")
            i+=1;return p
        if tok not in selections: raise ValueError("unsupported condition token")
        return selections[tok]
    def expr(op,sub):
        nonlocal i
        operands=[sub()]
        while i<len(tokens) and tokens[i]==op:
            i+=1;operands.append(sub())
        return lambda f:(all if op=="and" else any)(p(f) for p in operands)
    pred=expr("or",lambda:expr("and",atom))
    if i!=len(tokens): raise ValueError("unsupported trailing condition")
    def matches(event,platform):
        if platform.lower()!=product:return False
        f=event["fields"];kind=event["type"]
        channel=f.get("channel","").lower();eid=f.get("event_id")
        if category=="process_creation" and not (kind=="windows_event" and ((channel=="security" and eid==4688) or (channel=="microsoft-windows-sysmon/operational" and eid==1))):return False
        if category=="process_snapshot" and kind!="process":return False
        if category=="network_connection" and not (kind=="network_connection" or (kind=="windows_event" and channel=="microsoft-windows-sysmon/operational" and eid==3)):return False
        if service and channel!=({"sysmon":"microsoft-windows-sysmon/operational"}.get(service,service)):return False
        return pred(f)
    return matches

def evaluate(timeline,paths):
    import yaml
    if not 1<=len(paths)<=MAX_RULES:raise ValueError("provide 1–50 rule files")
    matches=[];unsupported=[];limited=False;budget=200000
    for i,path in enumerate(paths):
        try:
            rule=load_rule(path);pred=compile_rule(rule)
        except (ValueError,TypeError,yaml.YAMLError,RecursionError) as e:
            unsupported.append({"rule_index":i+1,"reason":"unsupported or invalid rule syntax/logsource/fields"});continue
        for event in timeline["events"]:
            if budget<=0 or len(matches)>=5000:limited=True;break
            budget-=1
            if pred(event,timeline["platform"]):
                matches.append({"rule_index":i+1,"title":rule["title"][:256],"event_id":event["id"],"source":event["source"]})
        if limited:break
    return {"schema":"artifacthog.sigma/1","evidence_sha256":timeline["evidence_sha256"],"matches":matches,"unsupported_rules":unsupported,"limited":limited or timeline["analysis_limited"],"limitation":"Restricted local Sigma subset; missing fields do not establish absence of activity."}
