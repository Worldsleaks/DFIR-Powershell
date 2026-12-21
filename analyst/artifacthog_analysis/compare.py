"""Compare independently verified acquisitions; host identity must be confirmed by an analyst."""
from collections import Counter
from .timeline import build_timeline

def compare(old,new,confirmed=False):
    a=old.meta.get("ComputerName");b=new.meta.get("ComputerName")
    if not confirmed or not isinstance(a,str) or not a.strip() or a.casefold()!=str(b).casefold() or old.info["platform"]!=new.info["platform"]:
        raise ValueError("same platform, reported hostname and explicit analyst confirmation required")
    # Full manifest differences remain separate from observations.
    ma,mb=old.manifest,new.manifest
    added=sorted(mb.keys()-ma.keys());removed=sorted(ma.keys()-mb.keys())
    changed=[{"artifact":k,"before_sha256":ma[k][1],"after_sha256":mb[k][1]} for k in sorted(ma.keys()&mb.keys()) if ma[k]!=mb[k]]
    def states(e):
        return {r["Artifact"].replace("\\","/"):r["Status"] for r in e.status}
    sa,sb=states(old),states(new)
    transitions=[{"artifact":k,"before":sa.get(k,"NotRecorded"),"after":sb.get(k,"NotRecorded"),
                  "before_sealed":k in ma,"after_sealed":k in mb}
                 for k in sorted(sa.keys()|sb.keys()) if sa.get(k)!=sb.get(k) or (k in ma)!=(k in mb)]
    unchanged=sum(ma[k]==mb[k] for k in ma.keys()&mb.keys())
    ta,tb=build_timeline(old),build_timeline(new)
    def snapshot(t):
        result=Counter()
        for e in t["events"]:
            f=e["fields"]
            if e["type"]=="process":key=("process",f.get("image") or f.get("name") or "")
            elif e["type"]=="network_connection":key=("network",str(f.get("protocol") or ""),str(f.get("local_address") or ""),str(f.get("local_port") or ""),str(f.get("remote_address") or ""),str(f.get("remote_port") or ""))
            else:continue
            result[key]+=1
        return result
    ca,cb=snapshot(ta),snapshot(tb)
    return {"schema":"artifacthog.compare/1","limited":any(t["analysis_limited"] or t["collection_limited"] for t in (ta,tb)),"platform":old.info["platform"],
        "before":{"evidence_sha256":ta["evidence_sha256"],"manifest_sha256":ta["manifest_sha256"],"coverage":ta["coverage"],"outcomes":ta["outcomes"],"limited":ta["analysis_limited"] or ta["collection_limited"]},
        "after":{"evidence_sha256":tb["evidence_sha256"],"manifest_sha256":tb["manifest_sha256"],"coverage":tb["coverage"],"outcomes":tb["outcomes"],"limited":tb["analysis_limited"] or tb["collection_limited"]},
        "added_artifacts":added,"removed_artifacts":removed,"changed_artifacts":changed,"unchanged_artifact_count":unchanged,"collection_outcome_transitions":transitions,
        "observation_differences":[{"observation":list(k),"before":ca[k],"after":cb[k]} for k in sorted(ca.keys()|cb.keys()) if ca[k]!=cb[k]],
        "limitation":"Reported hostname is not authenticated. Non-atomic observation differences are not proof of installation, deletion or compromise; compare collection outcomes and coverage."}
