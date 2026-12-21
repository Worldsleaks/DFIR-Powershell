import csv
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.report import cell, write_report
from artifacthog_analysis.timeline import build_timeline
from test_timeline import fixture, fake_verify

class ReportTests(unittest.TestCase):
    def test_formats_and_escaping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"case";fixture(root)
            with Evidence(root,"unused",verify_fn=fake_verify) as e:
                timeline=build_timeline(e)
            timeline["events"][0]["fields"]["name"]="<script>alert(1)</script>"
            timeline["events"][0]["source"]["artifact"]="=formula"
            result=write_report(timeline,Path(tmp)/"output",root)
            out=Path(tmp)/"output"
            self.assertEqual(result["events"],3)
            html=(out/"report.html").read_text()
            self.assertNotIn("<script>",html)
            self.assertIn("&lt;script&gt;",html)
            self.assertIn("Content-Security-Policy",html)
            with (out/"events.csv").open(newline="") as f:
                self.assertEqual(next(csv.DictReader(f))["artifact"],"'=formula")
            self.assertEqual(json.loads((out/"report.json").read_text())["timeline"],timeline)
            self.assertEqual(len(list(out.iterdir())),5)
            for line in (out/"SHA256SUMS").read_text().splitlines():
                checksum,name=line.split("  ")
                self.assertEqual(checksum,hashlib.sha256((out/name).read_bytes()).hexdigest())
            with self.assertRaises(ValueError):write_report(timeline,out,root)
            with self.assertRaises(ValueError):write_report(timeline,root/"report",root)
    def test_spreadsheet(self):
        for dangerous in ("=1+1"," +1","-1","@SUM(A1)","\ttext","\rtext"):
            self.assertTrue(cell(dangerous).startswith("'"))
        self.assertEqual(cell("normal"),"normal")
