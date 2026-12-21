import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from artifacthog_analysis.ai_export import parse_web_access, export_evidence
from artifacthog_analysis.enterprise import build_bundle, query_plan, read_manifest
from artifacthog_analysis.evidence import Evidence
from test_timeline import fixture, fake_verify, digest
from test_casework import connection

class EnterpriseTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.manifest=self.root/"approved.json"
        sources=[]
        for i in range(2):
            name=f"private-source-{i}"
            data=fixture(self.root/name,extra={"System Information/Active Connections.csv":connection(time=f"2026-01-01T10:0{i}:00Z")},
                         meta_extra={"ComputerName":name})
            sources.append({"path":name,"host_id":f"private-host-{i}","sha256":digest(data["manifest.sha256.csv"])})
        self.config={"schema":"artifacthog.enterprise.case/1","case_id":"private-case","sources":sources}
        self.manifest.write_text(json.dumps(self.config))
    @staticmethod
    def factory(*args):return Evidence(*args,verify_fn=fake_verify)
    def test_bundle(self):
        out=self.root/"out";result=build_bundle(self.manifest,"unused",out,factory=self.factory)
        self.assertEqual(result["hosts"],2)
        self.assertFalse((out/"INCOMPLETE").exists())
        self.assertTrue((out/"overview_es.html").is_file())
        links=json.loads((out/"01_correlations.json").read_text())["links"]
        self.assertEqual(len(links),1)
        self.assertEqual(len({r["host"] for r in links[0]["references"]}),2)
        self.assertTrue(all(r["artifact_id"].startswith("a-") for r in links[0]["references"]))
        for row in result["sources"]:
            context=json.loads((out/row["folder"]/"00_case_context.json").read_text())
            self.assertEqual(context["host"],row["host"])
        for line in (out/"SHA256SUMS").read_text().splitlines():
            sha,name=line.split("  ",1);content=(out/name).read_bytes()
            self.assertEqual(hashlib.sha256(content).hexdigest(),sha)
            self.assertNotIn(b"private-source",content)
            self.assertNotIn(b"private-host",content)
            self.assertNotIn(b"8.8.8.8",content)
        self.assertFalse(list(out.rglob("*.sqlite")))
    def test_failed_manifest_and_tamper(self):
        self.config["sources"][1]["sha256"]="a"*64;self.manifest.write_text(json.dumps(self.config))
        with self.assertRaises(ValueError):build_bundle(self.manifest,"unused",self.root/"bad",factory=self.factory)
        self.assertTrue((self.root/"bad"/"INCOMPLETE").is_file())
        self.config["sources"].append(self.config["sources"][0]);self.manifest.write_text(json.dumps(self.config))
        with self.assertRaises(ValueError):read_manifest(self.manifest)
    def test_web_access_privacy(self):
        raw=b'8.8.8.8 - private_user [01/Jan/2026:11:12:13 +0100] "GET /private?token=SECRET HTTP/1.1" 200 50 "-" "secret-agent"'
        parsed=parse_web_access(raw)
        self.assertEqual(parsed["timestamp_utc"],"2026-01-01T10:12:13.000000Z")
        root=self.root/"web";fixture(root,"Linux",{"logs/web/nginx_access.log.tail":raw+b"\n"},architecture="amd64")
        result=self.root/"web-out"
        with self.factory(root,"unused") as e:export_evidence(e,result)
        data=next(result.glob("web_*.jsonl")).read_text()
        self.assertNotIn("SECRET",data);self.assertNotIn("8.8.8.8",data)
        self.assertIn('"http_status":200',data)
    def test_offline_query_plan(self):
        result=query_plan(["ip:8.8.8.8","sha256:"+"a"*64],"2026-01-01T00:00:00Z","2026-01-02T00:00:00Z")
        self.assertEqual({q["provider"] for q in result["plans"]},{"google-secops","sentinel","defender"})
        with self.assertRaises(ValueError):query_plan(['ip:8.8.8.8" OR 1=1'],"2026-01-01T00:00:00Z","2026-01-02T00:00:00Z")
