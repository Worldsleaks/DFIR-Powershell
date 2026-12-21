"""Advanced bridge integrity, source clock and return-citation controls."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from artifacthog_analysis.ai_export import digest, encoded, export_evidence
from artifacthog_analysis.chronoforge_bridge import CASE_OUTPUTS, REVIEW, handoff, review
from artifacthog_analysis.evidence import Evidence
from test_timeline import fixture, fake_verify, digest as bytes_digest
from test_deep_323 import WEB

def reseal(path):
    (path/"SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in sorted(path.iterdir()) if p.is_file() and p.name!="SHA256SUMS"))
    return digest(path/"SHA256SUMS")

def synthetic_case(bridge,case):
    """Minimal sealed CF-shaped fixture; real upstream importer tested separately."""
    case.mkdir()
    name=sorted(p.name for p in bridge.glob("*_[0-9][0-9][0-9][0-9].jsonl"))[0]
    row=json.loads((bridge/name).read_text().splitlines()[1])
    header=json.loads((bridge/name).read_text().splitlines()[0])
    identity={"path":"input1/"+name,"sha256":digest(bridge/name),"locator":"2"}
    uid=hashlib.sha256(encoded(identity).rstrip(b"\n")).hexdigest()
    data={"event_uid":uid,"provenance":{**identity,"adapter":"artifacthog"},"upstream_reference":row["evidence"],
          "upstream_event_id":row["event_id"],"upstream_export_id":header["export_id"],
          "timestamp_utc":row["timestamp_utc"],"time_semantics":"occurrence"}
    for file in CASE_OUTPUTS:
        (case/file).write_bytes(b"synthetic fixture\n")
    (case/"timeline.jsonl").write_bytes(encoded(data))
    (case/"summary.json").write_bytes(encoded({"upstream_derivative":{"sha256sums":digest(bridge/"SHA256SUMS")}}))
    reseal_case(case)
    return "CF:"+uid

def reseal_case(case):
    (case/"manifest.json").write_bytes(encoded({"algorithm":"SHA-256","outputs":{
        name:{"sha256":digest(case/name),"size_bytes":(case/name).stat().st_size} for name in sorted(CASE_OUTPUTS)}}))
    return digest(case/"manifest.json")

class Bridge334(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        raw=self.root/"raw"
        rec=fixture(raw,"Linux",{"logs/web/nginx_access.log.tail":WEB},architecture="amd64")
        self.ai=self.root/"ai"
        with Evidence(raw,"unused",bytes_digest(rec["manifest.sha256.csv"]),verify_fn=fake_verify) as e:
            export_evidence(e,self.ai,chunk_records=2)
    def bridge(self):
        path=self.root/"bridge";summary=handoff(self.ai,digest(self.ai/"SHA256SUMS"),path)
        return path,summary
    def test_occurrence_context_and_deterministic_lineage(self):
        path,summary=self.bridge()
        self.assertEqual(summary["events"],1)
        self.assertGreater(summary["contextual_records_retained"],0)
        refs=[json.loads(line) for line in (path/"bridge-references.jsonl").read_text().splitlines()]
        self.assertEqual(len(refs),summary["scanned_records"])
        self.assertEqual(len({x["reference_id"] for x in refs}),len(refs))
        for ref in refs:
            self.assertEqual(digest(self.ai/ref["chunk"]),ref["chunk_sha256"])
            original=json.loads((self.ai/ref["chunk"]).read_text().splitlines()[ref["chunk_row"]-1])
            self.assertEqual(original["evidence"]["sha256"],ref["artifact_sha256"])
        context=[json.loads(line) for line in (path/"contextual-records.jsonl").read_text().splitlines()]
        self.assertTrue(any(x["reference"]["observation_utc"] and not x["reference"]["timestamp_utc"] for x in context))
        self.assertTrue(all(x["reference"]["time_basis"]!="source" for x in context))
        self.assertTrue(all(x["record"]["record_kind"]!="event" or x["record"]["time_basis"]!="source" for x in context))
        second=self.root/"second";handoff(self.ai,digest(self.ai/"SHA256SUMS"),second)
        self.assertEqual(digest(path/"SHA256SUMS"),digest(second/"SHA256SUMS"))
        for file in path.iterdir():
            self.assertNotIn("SECRET",file.read_text())
            self.assertNotIn("8.8.8.8",file.read_text())
    def change_chunk(self,fn):
        p=next(self.ai.glob("web_*.jsonl"))
        rows=[json.loads(x) for x in p.read_text().splitlines()]
        fn(rows);p.write_bytes(b"".join(encoded(x) for x in rows))
        catalog=self.ai/"02_artifact_index.json";obj=json.loads(catalog.read_text())
        for chunk in obj["chunks"]:
            if chunk["file"]==p.name:chunk["sha256"]=digest(p)
        catalog.write_bytes(encoded(obj))
        clock=self.ai/"04_timeline_index.json";obj=json.loads(clock.read_text())
        for chunk in obj["chunks"]:
            if chunk["file"]==p.name:chunk["sha256"]=digest(p)
        clock.write_bytes(encoded(obj))
        return reseal(self.ai)
    def test_resealed_crosswired_chunk(self):
        expected=self.change_chunk(lambda rows:rows[0].update(export_id="f"*24))
        with self.assertRaises(ValueError):handoff(self.ai,expected,self.root/"bad")
    def test_resealed_wrong_reference(self):
        expected=self.change_chunk(lambda rows:rows[1]["evidence"].update(sha256="f"*64))
        with self.assertRaises(ValueError):handoff(self.ai,expected,self.root/"bad")
    def test_resealed_observation_time_disguised(self):
        expected=self.change_chunk(lambda rows:rows[1].update(time_basis="collector_observation"))
        with self.assertRaises(ValueError):handoff(self.ai,expected,self.root/"bad")
    def test_review_and_tamper(self):
        bridge,_=self.bridge();case=self.root/"case";cid=synthetic_case(bridge,case)
        request=self.root/"request.json";request.write_bytes(encoded({"schema":REVIEW,"citations":[cid]}))
        def run(out,case_digest=None):
            return review(bridge,digest(bridge/"SHA256SUMS"),case,case_digest or digest(case/"manifest.json"),request,self.root/out)
        doc=run("review")
        self.assertFalse(doc["execution_authorized"])
        self.assertEqual(doc["citations"][0]["reference"]["time_basis"],"source")
        self.assertEqual(doc["request_sha256"],digest(request))
        with self.assertRaises(ValueError):run("bad","f"*64)
        request.write_bytes(encoded({"schema":REVIEW,"citations":[cid,cid]}))
        with self.assertRaises(ValueError):run("bad2")
        request.write_bytes(encoded({"schema":REVIEW,"citations":["CF:"+"f"*64]}))
        with self.assertRaises(ValueError):run("bad3")
        request.write_bytes(encoded({"schema":REVIEW,"citations":[cid]}))
        row=json.loads((case/"timeline.jsonl").read_text())
        row["upstream_reference"]["sha256"]="f"*64
        (case/"timeline.jsonl").write_bytes(encoded(row))
        with self.assertRaises(ValueError):run("bad4")
        with self.assertRaises(ValueError):run("bad5",reseal_case(case))
        self.assertFalse((self.root/"bad5").exists())

if __name__=="__main__":unittest.main()
