"""Language integrity and GUI backend integration; no native display required."""
import csv
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from artifacthog_analysis import casework as c
from artifacthog_analysis import detections, report_locale
from artifacthog_analysis.case_report import FILES, write_case_report
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.gui_backend import Workspace
from artifacthog_analysis.report import REPORT_FILES, write_report
from artifacthog_analysis.timeline import build_timeline
from test_timeline import fixture,fake_verify,digest

def factory(*args):
    return Evidence(*args,verify_fn=fake_verify)

def verify_inventory(test,path,expected):
    rows=(path/"SHA256SUMS").read_text(encoding="utf-8").splitlines()
    actual=set()
    for line in rows:
        sha,name=line.split("  ",1);actual.add(name)
        test.assertEqual(hashlib.sha256((path/name).read_bytes()).hexdigest(),sha)
    test.assertEqual(actual,set(expected))

class BilingualTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.evidence=self.root/"evidence"
        self.records=fixture(self.evidence,extra={
            "System Information/Services.csv":b"Name,PathName\n<script>,C:\\Windows\\Temp\\sample.exe\n",
            "System Information/Scheduled Tasks.json":b"[]",
            "System Information/Active Connections.csv":b"OwningProcess,CreationTime,LocalAddress,RemoteAddress,LocalPort,RemotePort,State\n11,2026-01-01T10:01:00Z,10.1.2.3,8.8.8.8,1234,443,Established\n"})
    def case(self):
        ws=Workspace.create(self.root/"case.sqlite","IR-LANG")
        with patch.object(c,"Evidence",factory):
            result,summary=ws.import_evidence("host-a",self.evidence,"unused",digest(self.records["manifest.sha256.csv"]))
        self.assertTrue(result["digest_compared"])
        return ws,summary

    def test_single_reports_both_and_canonical_timeline(self):
        with factory(self.evidence,"unused") as e:t=build_timeline(e)
        t["events"][0]["fields"]["name"]="<script>alert(1)</script>"
        t["warnings"].append({"reason":"3 invalid process records omitted"})
        out=self.root/"both"
        result=write_report(t,out,self.evidence,"both")
        self.assertEqual(result["report_language"],"both")
        for lang in ("en","es"):
            verify_inventory(self,out/lang,REPORT_FILES)
            obj=json.loads((out/lang/"report.json").read_text(encoding="utf-8"))
            self.assertEqual(obj["timeline"],t);self.assertEqual(obj["summary"]["report_language"],lang)
            text=(out/lang/"report.html").read_text(encoding="utf-8")
            self.assertIn('lang="'+lang+'"',text);self.assertNotIn("<script>",text)
        es=(out/"es"/"report.html").read_text(encoding="utf-8")
        self.assertIn("Informe forense de ArtifactHog",es)
        self.assertIn("3 registros de proceso inválidos omitidos",es)
        verify_inventory(self,out,[f"{lang}/{name}" for lang in ("en","es") for name in (*REPORT_FILES,"SHA256SUMS")])

    def test_bilingual_case_same_provenance(self):
        ws,summary=self.case()
        rows=ws.findings()["findings"]
        ws.review(rows[0]["finding_id"],"investigating","analyst","=notes <script> sin traducir")
        ws.register_ioc("ip:8.8.8.8","Original note")
        out=self.root/"report"
        result=ws.report(out,"both")
        self.assertEqual(result["report_language"],"both")
        for lang in ("en","es"):verify_inventory(self,out/lang,FILES)
        a,b=[json.loads((out/lang/"technical.json").read_text(encoding="utf-8")) for lang in ("en","es")]
        self.assertEqual(a["summary"],b["summary"])
        self.assertEqual(a["generated_utc"],b["generated_utc"])
        self.assertEqual(a["correlation"],b["correlation"])
        self.assertEqual(a["review_history"],b["review_history"])
        self.assertEqual(a["findings"][0]["references"],b["findings"][0]["references"])
        self.assertNotEqual(a["findings"][0]["display"]["title"],b["findings"][0]["display"]["title"])
        es=(out/"es"/"technical.html").read_text(encoding="utf-8")
        self.assertIn("informe técnico del caso",es);self.assertIn("En investigación",es)
        self.assertNotIn("<script>",es);self.assertIn("&lt;script&gt;",es)
        self.assertIn("resumen ejecutivo del caso",(out/"es"/"executive.html").read_text(encoding="utf-8"))
        self.assertNotIn("Original note",(out/"es"/"executive.html").read_text(encoding="utf-8"))
        with (out/"es"/"findings.csv").open(newline="",encoding="utf-8") as f:
            row=next(csv.DictReader(f));self.assertIn("Ejecutable",row["title"])
            self.assertEqual(row["severity"],"medium")
        self.assertIn("'=notes",(out/"es"/"reviews.csv").read_text(encoding="utf-8"))
        verify_inventory(self,out,[f"{lang}/{name}" for lang in ("en","es") for name in (*FILES,"SHA256SUMS")])

    def test_every_rule_has_spanish_translation(self):
        for _,title,recommendation in detections.RULES.values():
            self.assertNotEqual(report_locale.wording("es",title),title)
            self.assertNotEqual(report_locale.wording("es",recommendation),recommendation)

    def test_reject_bad_language_before_output(self):
        with factory(self.evidence,"unused") as e:t=build_timeline(e)
        dest=self.root/"bad"
        with self.assertRaises(ValueError):write_report(t,dest,self.evidence,"../../es")
        self.assertFalse(dest.exists())
        ws,_=self.case()
        with self.assertRaises(ValueError):ws.report(dest,"other")
        self.assertFalse(dest.exists())

    def test_workspace_actions_and_output_guard(self):
        ws,summary=self.case()
        self.assertEqual(summary["counts"]["acquisitions"],1)
        events=ws.events(event_type="network_connection")
        self.assertEqual(len(events["events"]),1)
        findings=ws.findings()["findings"]
        f=findings[0];ws.review(f["finding_id"],"confirmed","analyst","Reviewed")
        self.assertEqual(ws.history(f["finding_id"])[0]["disposition"],"confirmed")
        iocs,summary=ws.register_ioc("ip:8.8.8.8","Local")
        self.assertEqual(len(iocs),1)
        self.assertEqual(ws.correlations()["total_ioc_matches"],1)
        with self.assertRaises(ValueError):ws.report(self.evidence/"report","es")
        out=self.root/"spanish";ws.report(out,"es");verify_inventory(self,out,FILES)
        self.assertTrue((out/"executive.html").is_file())
        with self.assertRaises(ValueError):ws.report(out,"es")

    def test_single_language_english_backward_compatible(self):
        with factory(self.evidence,"unused") as e:t=build_timeline(e)
        out=self.root/"en"
        write_report(t,out,self.evidence)
        self.assertEqual({x.name for x in out.iterdir()},set(REPORT_FILES)|{"SHA256SUMS"})
        self.assertIn("ArtifactHog forensic report",(out/"report.html").read_text(encoding="utf-8"))
        verify_inventory(self,out,REPORT_FILES)
