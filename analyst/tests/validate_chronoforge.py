"""Cross-project synthetic test against pinned public ChronoForge source."""
import argparse
import json
from pathlib import Path
import tempfile
import sys
from artifacthog_analysis.ai_export import digest, export_evidence
from artifacthog_analysis.chronoforge_bridge import handoff, review, REVIEW
from artifacthog_analysis.evidence import Evidence
from test_timeline import fixture, fake_verify
from test_deep_323 import WEB

def run(repo):
    sys.path.insert(0,str(Path(repo).resolve()/"src"))
    from chronoforge.artifacthog import import_artifacthog
    with tempfile.TemporaryDirectory() as work:
        root=Path(work);source=root/"source"
        fixture(source,"Linux",{"logs/web/nginx_access.log.tail":WEB},architecture="amd64")
        ai=root/"ai"
        with Evidence(source,"unused",verify_fn=fake_verify) as e:export_evidence(e,ai)
        bridge=root/"bridge";summary=handoff(ai,digest(ai/"SHA256SUMS"),bridge)
        case=root/"chronoforge";import_artifacthog(bridge,case,case_id="synthetic-artifacthog")
        events=[json.loads(line) for line in (case/"timeline.jsonl").read_text(encoding="utf-8").splitlines()]
        matches=[row for row in events if row.get("event_type")=="web_event"]
        if len(events)!=summary["events"] or len(matches)!=1:raise AssertionError(f"ChronoForge event count or web type mismatch: {len(events)} / {summary['events']}")
        if "8.8.8.8" in json.dumps(matches) or "SECRET" in json.dumps(matches):raise AssertionError("privacy regression")
        # Confirm upstream source hash survived; no generic JSON remapping.
        expected=next(json.loads(line)["evidence"]["sha256"] for path in bridge.glob("network_*.jsonl") for line in path.read_text().splitlines() if json.loads(line).get("event_type")=="web_event")
        if expected not in json.dumps(matches[0]):raise AssertionError("upstream provenance lost")
        if summary["contextual_records_retained"]<1 or any(x.get("time_semantics")!="occurrence" for x in events):
            raise AssertionError("observation versus source clock regression")
        request=root/"request.json"
        request.write_text(json.dumps({"schema":REVIEW,"citations":["CF:"+matches[0]["event_uid"]]}))
        result=review(bridge,digest(bridge/"SHA256SUMS"),case,digest(case/"manifest.json"),request,root/"review")
        ref=result["citations"][0]["reference"]
        if ref["artifact_sha256"]!=expected or ref["time_basis"]!="source" or result["execution_authorized"]:
            raise AssertionError("citation round trip failed")
        print(f"ChronoForge: {len(events)} occurrence events, {summary['contextual_records_retained']} contextual records retained; original artifact digest and exact CF citation round trip preserved.")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--chronoforge",required=True);run(p.parse_args().chronoforge)
