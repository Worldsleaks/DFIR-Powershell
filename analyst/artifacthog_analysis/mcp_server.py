"""Local read-only MCP facade for verified, analyst-approved evidence copies."""
import argparse
import collections
import hashlib
import itertools
import json
import re
import threading
from pathlib import Path
from .evidence import Evidence, HEX, is_link
from .timeline import build_timeline, timestamp
from . import __version__
from .detections import analyze
from .ai_export import artifact_id

ID = re.compile(r"[0-9a-f]{24}\Z")
EVENT_ID = re.compile(r"e[0-9]{6}\Z")
TYPES = {"process","network_connection","log_event","audit_event","software_install_event","windows_event","socket_owner","process_cpu","web_event","prefetch_run"}
KNOWN_OUTCOMES = {"Collected","Partial","Skipped","Failed","NoData","NotApplicable","Unavailable","Error","NotPresent"}
FIXED_ARTIFACTS = {"System Information/Processes.csv","System Information/Active Connections.csv",
                   "System Information/Recently Installed Software.csv","system/processes.jsonl","logs/journal.txt","network/proc-tcp.txt","network/proc-tcp6.txt","network/proc-udp.txt","network/proc-udp6.txt","network/socket-owners.jsonl"}
MAX_CASES = 100

class CaseCatalog:
    def __init__(self, root, verifier, expected=None, *, evidence_factory=Evidence):
        path=Path(root).absolute()
        if is_link(path) or not path.is_dir():
            raise ValueError("case root must be a real directory")
        self.root=path.resolve()
        self.verifier=Path(verifier).absolute()
        self.expected=expected or {}
        self.factory=evidence_factory
        self.lock=threading.Lock()
        self.cases={}
        self.session_digests={}
        entries=list(itertools.islice(self.root.iterdir(),1001))
        if len(entries)>1000:
            raise ValueError("case root contains too many entries; use a dedicated directory")
        for entry in sorted(entries):
            if is_link(entry) or entry.resolve().parent!=self.root:
                continue
            if (entry.is_dir() and (entry/"manifest.sha256.csv").is_file()) or (entry.is_file() and entry.suffix.lower()==".zip"):
                key=hashlib.sha256(entry.name.encode("utf-8")).hexdigest()[:24]
                if key in self.cases or len(self.cases)>=MAX_CASES:
                    raise ValueError("case catalog collision or case limit reached")
                self.cases[key]=entry
        if any(k not in self.cases or not HEX.fullmatch(v) for k,v in self.expected.items()):
            raise ValueError("invalid expected-digest mapping")

    def list_cases(self):
        return {"cases":[{"case_id":key,"format":"directory" if path.is_dir() else "zip",
                         "external_digest_configured":key in self.expected} for key,path in self.cases.items()]}

    def _query(self, case_id, func):
        if not isinstance(case_id,str) or not ID.fullmatch(case_id) or case_id not in self.cases:
            raise ValueError("unknown case ID")
        p=self.cases[case_id]
        if is_link(p) or p.resolve().parent!=self.root:
            raise ValueError("case location changed")
        if not self.lock.acquire(blocking=False):
            raise ValueError("another case analysis is running; retry later")
        try:
            with self.factory(p,self.verifier,self.expected.get(case_id)) as evidence:
                actual=evidence.info["input_sha256"].lower()
                previous=self.session_digests.setdefault(case_id,actual)
                if previous!=actual:
                    raise ValueError("case changed since first verification; restart catalog after approved replacement")
                return func(evidence)
        except (ValueError,OSError) as exc:
            # Do not leak local filesystem names or arbitrary evidence text into MCP errors.
            raise ValueError("case verification or analysis failed") from exc
        finally:
            self.lock.release()

    def verify_case(self,case_id):
        return self._query(case_id,lambda e: {"verified":True,"platform":e.info["platform"],
            "evidence_sha256":e.info["input_sha256"],"manifest_sha256":e.manifest_digest,
            "external_digest_compared":bool(e.info.get("digest_compared")),"status_validated":e.info.get("status_validated") is True,
            "limitation":"Internal consistency is not proof of authenticity."})

    def get_acquisition_summary(self,case_id):
        def summary(e):
            counts=collections.Counter()
            for row in e.status:
                state=row.get("Status")
                counts[state if state in KNOWN_OUTCOMES else "Other"]+=1
            return {"platform":e.info["platform"],"sealed_members":len(e.manifest),"outcomes":dict(counts),
                "collection_status":e.meta.get("Status") if e.meta.get("Status") in ("Partial","CompletedWithRecordedOutcomes") else "Unknown",
                "collection_limited":e.meta.get("Status")=="Partial" or bool(counts["Partial"] or counts["Failed"] or counts["Unavailable"]),"evidence_sha256":e.info["input_sha256"],
                "external_digest_compared":bool(e.info.get("digest_compared")),"status_validated":e.info.get("status_validated") is True,
                "limitation":"Collection outcomes are not evidence of absence of compromise."}
        return self._query(case_id,summary)

    def get_collection_coverage(self,case_id,limit=50,offset=0):
        if type(limit) is not int or not 1<=limit<=100 or type(offset) is not int or not 0<=offset<=100000:
            raise ValueError("invalid coverage paging")
        def coverage(e):
            rows=[]
            for row in sorted(e.status,key=lambda r:r["Artifact"])[offset:offset+limit]:
                name=row["Artifact"].replace("\\","/")
                sealed=e.manifest.get(name)
                state=row.get("Status")
                rows.append({"artifact_id":artifact_id(name,sealed[1]) if sealed else None,
                             "label":name if name in FIXED_ARTIFACTS else "other_artifact",
                             "sha256":sealed[1] if sealed else None,"bytes":sealed[0] if sealed else None,
                             "outcome":state if state in KNOWN_OUTCOMES else "Other",
                             "started_utc":timestamp(row.get("StartedUtc")),"ended_utc":timestamp(row.get("EndedUtc"))})
            return {"rows":rows,"total":len(e.status),"next_offset":offset+limit if len(e.status)>offset+limit else None,
                    "external_digest_compared":bool(e.info.get("digest_compared")),"evidence_sha256":e.info["input_sha256"],
                    "limitation":"Names, source paths and error messages are redacted; skipped and missing sources are not negative evidence."}
        return self._query(case_id,coverage)

    def get_findings(self,case_id,limit=50,offset=0):
        if type(limit) is not int or not 1<=limit<=100 or type(offset) is not int or not 0<=offset<=20000:
            raise ValueError("invalid findings paging")
        def findings(e):
            t=build_timeline(e);d=analyze(e,t);rows=[]
            for f in d["findings"][offset:offset+limit]:
                rows.append({"finding_id":f["finding_id"],"rule_id":f["rule_id"],"severity":f["severity"],"confidence":"candidate",
                             "references":[{"artifact_id":artifact_id(r["artifact"],r["sha256"]),"sha256":r["sha256"],"record":r["record"]} for r in f["references"][:20]]})
            return {"findings":rows,"total":len(d["findings"]),"next_offset":offset+limit if len(d["findings"])>offset+limit else None,
                    "limited":d["limited"] or t["analysis_limited"] or t["collection_limited"],"evidence_sha256":t["evidence_sha256"],
                    "limitation":"Candidate rules, not verdicts; source paths and finding details stay local."}
        return self._query(case_id,findings)

    @staticmethod
    def _event(ev):
        src=ev["source"]
        artifact=src["artifact"]
        # Textual identifiers, IP addresses, log messages and arbitrary path names stay local.
        return {"id":ev["id"],"timestamp":ev["timestamp"],"time_basis":ev["time_basis"],"type":ev["type"],
                "source":{"artifact":artifact if artifact in FIXED_ARTIFACTS else "windows_event_log" if ev["type"]=="windows_event" else "classic_log",
                          "sha256":src["sha256"],"record":src["record"]},
                "fields":{k:v for k,v in ev["fields"].items() if k in {"pid","ppid","event_id","record_id","local_port","remote_port"} and type(v) is int}}

    def search_timeline(self,case_id,start_utc=None,end_utc=None,event_type=None,limit=50,offset=0):
        if type(limit) is not int or not 1<=limit<=100 or type(offset) is not int or not 0<=offset<=20000 or (event_type is not None and event_type not in TYPES):
            raise ValueError("invalid event type or limit (1–100)")
        start=timestamp(start_utc) if start_utc is not None else None
        end=timestamp(end_utc) if end_utc is not None else None
        if (start_utc is not None and start is None) or (end_utc is not None and end is None) or (start and end and start>end):
            raise ValueError("use ISO-8601 timestamps with explicit timezone and ordered range")
        def search(e):
            t=build_timeline(e)
            matches=[x for x in t["events"] if (not (start or end) or x["time_basis"]!="unresolved_source") and (not start or x["timestamp"]>=start) and (not end or x["timestamp"]<=end) and (not event_type or x["type"]==event_type)]
            return {"events":[self._event(x) for x in matches[offset:offset+limit]],"matched":len(matches),
                    "offset":offset,"next_offset":offset+limit if len(matches)>offset+limit else None,
                    "truncated":len(matches)>offset+limit,"analysis_warning_count":len(t["warnings"]),
                    "analysis_limited":t["analysis_limited"],"collection_limited":t["collection_limited"],"analysis_version":__version__,
                    "evidence_sha256":t["evidence_sha256"],"limitation":"Bounded parsed subset; snapshot observations are not source event times."}
        return self._query(case_id,search)

    def get_evidence_reference(self,case_id,event_id):
        if not isinstance(event_id,str) or not EVENT_ID.fullmatch(event_id):
            raise ValueError("invalid event ID")
        def lookup(e):
            timeline=build_timeline(e)
            for ev in timeline["events"]:
                if ev["id"]==event_id:
                    links=[{k:c[k] for k in ("from","to","type","confidence")} for c in timeline["correlations"] if event_id in (c["from"],c["to"])]
                    return {"event":self._event(ev),"candidate_correlations":links[:100],"correlations_truncated":len(links)>100,
                            "analysis_version":__version__,"analysis_limited":timeline["analysis_limited"],"collection_limited":timeline["collection_limited"],"evidence_sha256":timeline["evidence_sha256"],"limitation":"PID associations are tentative; use local report for original artifact paths."}
            return {"found":False,"analysis_version":__version__,"evidence_sha256":timeline["evidence_sha256"],"analysis_limited":timeline["analysis_limited"],"collection_limited":timeline["collection_limited"]}
        return self._query(case_id,lookup)

def build_server(catalog):
    from mcp.server import MCPServer
    from mcp.types import ToolAnnotations
    server=MCPServer("ArtifactHog")
    annotation=ToolAnnotations(read_only_hint=True,open_world_hint=False)
    @server.tool(annotations=annotation)
    def list_cases() -> dict:
        """List opaque IDs of analyst-approved offline case copies; no filenames."""
        return catalog.list_cases()
    @server.tool(annotations=annotation)
    def verify_case(case_id: str) -> dict:
        """Reverify a case using the operator-configured trusted verifier."""
        return catalog.verify_case(case_id)
    @server.tool(annotations=annotation)
    def get_acquisition_summary(case_id: str) -> dict:
        """Show collection outcome counts without raw metadata."""
        return catalog.get_acquisition_summary(case_id)
    @server.tool(annotations=annotation)
    def search_timeline(case_id: str,start_utc: str|None=None,end_utc: str|None=None,event_type: str|None=None,limit: int=50,offset: int=0) -> dict:
        """Find up to 100 normalized, redacted events; explicit timezone required."""
        return catalog.search_timeline(case_id,start_utc,end_utc,event_type,limit,offset)
    @server.tool(annotations=annotation)
    def get_evidence_reference(case_id: str,event_id: str) -> dict:
        """Return verified source hash, record number and tentative PID links."""
        return catalog.get_evidence_reference(case_id,event_id)
    @server.tool(annotations=annotation)
    def get_collection_coverage(case_id: str,limit: int=50,offset: int=0) -> dict:
        """Return paginated sealed source IDs and explicit collection outcomes, without arbitrary names."""
        return catalog.get_collection_coverage(case_id,limit,offset)
    @server.tool(annotations=annotation)
    def get_findings(case_id: str,limit: int=50,offset: int=0) -> dict:
        """Return bounded candidate rule IDs and verified provenance without raw finding details."""
        return catalog.get_findings(case_id,limit,offset)
    return server

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--case-root",required=True);p.add_argument("--verifier",required=True)
    p.add_argument("--expected-digests",help="Optional operator-owned JSON map of opaque case IDs to SHA-256")
    p.add_argument("--allow-model-access",action="store_true",help="Explicitly approve sending redacted forensic data to the MCP host")
    a=p.parse_args(argv)
    if not a.allow_model_access:
        p.error("explicit --allow-model-access is required; the MCP host may send data to a remote model")
    try:
        expected={}
        if a.expected_digests:
            path=Path(a.expected_digests)
            if not path.is_file() or path.stat().st_size>64*1024:
                raise ValueError("invalid digest configuration")
            expected=json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(expected,dict) or any(not isinstance(k,str) or not isinstance(v,str) for k,v in expected.items()):
                raise ValueError("digest configuration must be a string map")
        if not Path(a.verifier).is_file() or is_link(Path(a.verifier)):
            raise ValueError("trusted local verifier executable required")
        build_server(CaseCatalog(a.case_root,a.verifier,expected)).run(transport="stdio")
    except (ValueError,OSError,ImportError) as exc:
        p.exit(1,f"MCP startup failed: {exc}\n")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
