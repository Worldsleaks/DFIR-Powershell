"""Synthetic regressions for case ingestion, cross-host links, detection and reporting."""
import hashlib
import json
import os
import sqlite3
import zipfile
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from artifacthog_analysis import casework as c
from artifacthog_analysis import detections as d
from artifacthog_analysis.case_report import FILES,write_case_report
from artifacthog_analysis.evidence import Evidence, EvidenceIntegrityError
from artifacthog_analysis.timeline import build_timeline
from test_timeline import fixture,fake_verify,digest

SHA="a"*64
SERVICE="System Information/Services.csv"
TASK="System Information/Scheduled Tasks.json"
CONNECTION="System Information/Active Connections.csv"
PERSISTENCE="persistence/system-files.jsonl"

def factory(*args):
    return Evidence(*args,verify_fn=fake_verify)

def connection(ip="8.8.8.8",time="2026-01-01T10:01:00Z"):
    return ("OwningProcess,CreationTime,LocalAddress,RemoteAddress,LocalPort,RemotePort,State\n"
            f"11,{time},10.0.0.10,{ip},1234,443,Established\n").encode()

def persistence():
    entries=[
        {"path":"/etc/ld.so.preload","mode":"-rw-rw-rw-","uid":1000,"size":4,"sha256":SHA},
        {"path":"/etc/systemd/system/synthetic.service","mode":"Lrwxrwxrwx","symlink_target":"../../../tmp/synthetic.service","uid":0,"size":17},
        {"path":"/var/spool/cron/alice","mode":"-rw-------","uid":1000,"size":4,"sha256":"b"*64},
        {"path":"/etc/cron.d/normal","mode":"-rw-r--r--","uid":0,"size":4,"sha256":"c"*64},
    ]
    return ("\n".join(json.dumps(x) for x in entries)+"\n").encode()

class CaseTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.db=self.root/"case.sqlite";c.init_case(self.db,"IR-SYNTHETIC")

    def add(self,name,host,platform="Windows",extra=None,**meta):
        root=self.root/name
        base={SERVICE:b'Name,PathName\nSynthetic,C:\\Windows\\Temp\\sample.exe\n',TASK:b"[]",CONNECTION:connection()} if platform=="Windows" else {PERSISTENCE:persistence()}
        if extra:base.update(extra)
        records=fixture(root,platform,base,architecture="amd64" if platform=="Linux" else None,meta_extra={"ComputerName":name,**meta})
        result=c.ingest(self.db,host,root,"unused",digest(records["manifest.sha256.csv"]),factory=factory)
        return root,result

    def test_windows_persistence_and_no_arguments(self):
        p=self.root/"fixture"
        fixture(p,extra={SERVICE:b'Name,PathName\nSynthetic,"""C:\\Windows\\Temp\\sample.exe"" secret-token"\n',
                        TASK:json.dumps([{"TaskName":"<script>alert(1)</script>","Actions":[{"Execute":"C:\\Users\\alice\\AppData\\Local\\Temp\\sample.exe","Arguments":"SECRET_TOKEN"}]}]).encode()})
        with factory(p,"unused") as e:r=d.analyze(e,build_timeline(e))
        self.assertEqual({x["rule_id"] for x in r["findings"]},{"AH-WIN-004","AH-WIN-005"})
        self.assertNotIn("SECRET_TOKEN",json.dumps(r));self.assertNotIn("secret-token",json.dumps(r))
        self.assertTrue(all(len(x["references"][0]["sha256"])==64 for x in r["findings"]))
        self.assertTrue(r["limited"])  # no Security/System EVTX in fixture

    def test_linux_persistence_and_hash_allowlist(self):
        _,r=self.add("linux","linux-host","Linux")
        with c.database(self.db,readonly=True) as db:
            rows=c.finding_rows(db)
            self.assertEqual({x["rule_id"] for x in rows},{"AH-LNX-001","AH-LNX-002","AH-LNX-003","AH-LNX-004"})
            self.assertEqual({x[0] for x in db.execute("SELECT value FROM observations WHERE kind='sha256'")},{SHA,"c"*64})
            self.assertTrue(r["limited"])  # legacy timezone ambiguity

    def test_same_host_and_time_window(self):
        self.add("a","host-a")
        self.add("b","host-a")
        self.add("c","host-b",extra={CONNECTION:connection(time="2026-01-01T12:01:00Z")})
        with c.database(self.db,readonly=True) as db:
            self.assertEqual(len(c.correlate(db,3600)["links"]),0)
            report=c.correlate(db,7200)
            self.assertEqual(len(report["links"]),1)
            ref=report["links"][0]["references"]
            self.assertEqual({x["host_id"] for x in ref},{"host-a","host-b"})
            self.assertTrue(all(len(x["evidence_sha256"])==64 and x["source"]["event_id"] for x in ref))

    def test_private_and_observation_filters(self):
        self.add("a","host-a",extra={CONNECTION:connection("10.0.0.20","")})
        self.add("b","host-b",extra={CONNECTION:connection("10.0.0.20","")})
        with c.database(self.db,readonly=True) as db:
            self.assertFalse(c.correlate(db)["links"])
            self.assertEqual(len(c.correlate(db,include_private=True)["links"]),1)
            self.assertFalse(c.correlate(db,include_private=True,source_only=True)["links"])

    def test_duplicate_manifest_and_transaction_rollback(self):
        source,_=self.add("a","host-a")
        with self.assertRaises(ValueError):c.ingest(self.db,"host-b",source,"unused",factory=factory)
        source2=self.root/"b";fixture(source2,meta_extra={"ComputerName":"b"})
        with patch.object(c,"MAX_EVENTS",1),self.assertRaises(ValueError):
            c.ingest(self.db,"host-b",source2,"unused",factory=factory)
        with c.database(self.db,readonly=True) as db:
            self.assertEqual(c.count(db,"acquisitions"),1)
            self.assertEqual(c.count(db,"events"),3)
            self.assertTrue(db.execute("PRAGMA foreign_key_check").fetchall()==[])

    def test_integrity_failure_has_no_rows(self):
        root=self.root/"bad";fixture(root)
        def changed(*args):
            e=factory(*args)
            (root/"System Information/Processes.csv").write_bytes(b"tamper")
            return e
        with self.assertRaises(EvidenceIntegrityError):c.ingest(self.db,"bad",root,"unused",factory=changed)
        with c.database(self.db,readonly=True) as db:self.assertEqual(c.count(db,"acquisitions"),0)

    def test_registration_matches_hash_and_review_history(self):
        self.add("a","linux-a","Linux")
        self.add("b","linux-b","Linux")
        with c.database(self.db) as db:
            c.add_ioc(db,"sha256:"+SHA,"synthetic reviewed hash")
            with self.assertRaises(sqlite3.IntegrityError):c.add_ioc(db,"sha256:"+SHA)
            f=c.finding_rows(db)[0]
            c.review(db,f["finding_id"],"investigating","operator","test")
            c.review(db,f["finding_id"],"dismissed","operator","=formula")
            result=c.correlate(db)
            self.assertEqual(len(result["ioc_matches"]),2)
            self.assertEqual(result["links"][0]["type"],"shared_registered_file_hash")
            self.assertIsNone(result["links"][0]["gap_seconds"])
            latest=next(x for x in c.finding_rows(db) if x["finding_id"]==f["finding_id"])
            self.assertEqual(latest["disposition"],"dismissed")
            self.assertEqual(c.count(db,"reviews"),2)

    def test_report_provenance_escape_and_inventory(self):
        source,_=self.add("a","host-a",extra={SERVICE:b'Name,PathName\n<script>,C:\\Windows\\Temp\\sample.exe\n'})
        with c.database(self.db) as db:
            f=c.finding_rows(db)[0]
            c.review(db,f["finding_id"],"investigating","operator","=HYPERLINK(1)")
            with self.assertRaises(ValueError):c.new_case_output(db,source/"new-report",self.db)
            with self.assertRaises(ValueError):c.new_case_output(db,str(self.db)+"-wal",self.db)
        with c.database(self.db,readonly=True) as db:
            db.execute("BEGIN")
            report=self.root/"report"
            write_case_report(db,report,c.correlate(db))
        self.assertEqual({x.name for x in report.iterdir()},set(FILES)|{"SHA256SUMS"})
        for line in (report/"SHA256SUMS").read_text().splitlines():
            sha,name=line.split("  ")
            self.assertEqual(sha,hashlib.sha256((report/name).read_bytes()).hexdigest())
        html=(report/"technical.html").read_text()
        self.assertNotIn("<script>",html);self.assertIn("&lt;script&gt;",html)
        self.assertIn("'=HYPERLINK(1)",(report/"reviews.csv").read_text())
        self.assertNotIn("HYPERLINK",(report/"executive.html").read_text())
        self.assertNotIn(str(source), (report/"technical.json").read_text())

    def test_search_pagination_and_readonly(self):
        self.add("a","host-a")
        with c.database(self.db,readonly=True) as db:
            page=c.search_events(db,limit=1)
            self.assertEqual(page["next_offset"],1)
            self.assertNotEqual(page["events"][0]["id"],c.search_events(db,limit=1,offset=1)["events"][0]["id"])
            self.assertEqual(len(c.search_events(db,event_type="network_connection")["events"]),1)
            with self.assertRaises(sqlite3.OperationalError):db.execute("DELETE FROM events")

    def test_evtx_rules_require_correct_channel_and_provider(self):
        root=self.root/"win";fixture(root,extra={SERVICE:b"Name,PathName\n",TASK:b"[]"})
        with factory(root,"unused") as evidence:
            t=build_timeline(evidence)
            base={"type":"windows_event","timestamp":"2026-01-01T10:00:00.000000Z","time_basis":"source",
                  "source":{"artifact":"Event Viewer/synthetic.evtx","record":1,"sha256":SHA}}
            t["events"]=[{**base,"id":f"e{i:06d}","fields":{"channel":"Security","provider":"Microsoft-Windows-Security-Auditing","event_id":4625,"source_ip":"8.8.8.8"},"source":{**base["source"],"record":i}} for i in range(1,6)]
            t["events"].append({**base,"id":"e000006","fields":{"channel":"Application","provider":"Service Control Manager","event_id":7045}})
            t["events"].append({**base,"id":"e000007","fields":{"channel":"System","provider":"Service Control Manager","event_id":7045}})
            r=d.analyze(evidence,t)
        self.assertEqual({x["rule_id"] for x in r["findings"]},{"AH-WIN-001","AH-WIN-006"})
        burst=next(x for x in r["findings"] if x["rule_id"]=="AH-WIN-006")
        self.assertEqual(len(burst["references"]),5)

    def test_duplicate_zip_transport_manifest(self):
        root,_=self.add("a","host-a")
        archive=self.root/"same.zip"
        with zipfile.ZipFile(archive,"w") as z:
            for path in root.rglob("*"):
                if path.is_file():z.write(path,path.relative_to(root).as_posix())
        with self.assertRaises(ValueError):c.ingest(self.db,"host-b",archive,"unused",factory=factory)

    def test_correlation_caps(self):
        self.add("a","host-a")
        self.add("b","host-b")
        with c.database(self.db,readonly=True) as db,patch.object(c,"MAX_PAIRS",0):
            r=c.correlate(db)
            self.assertTrue(r["limited"]);self.assertEqual(r["links"],[])

    @unittest.skipUnless(os.environ.get("ARTIFACTHOG_VERIFY"),"compiled verifier required")
    def test_actual_verifier_case_ingest(self):
        root=self.root/"native";records=fixture(root,extra={SERVICE:b'Name,PathName\n',TASK:b"[]"})
        data=c.ingest(self.db,"native-host",root,os.environ["ARTIFACTHOG_VERIFY"],digest(records["manifest.sha256.csv"]))
        self.assertTrue(data["digest_compared"]);self.assertTrue(data["status_validated"])
        with c.database(self.db,readonly=True) as db:
            self.assertEqual(c.count(db,"acquisitions"),1)

    def test_cli_and_wrong_database(self):
        source=self.root/"a";fixture(source)
        with patch.object(c,"Evidence",factory):
            self.assertEqual(c.main(["status","--db",str(self.db)]),2)
            self.assertEqual(c.main(["add","--db",str(self.db),"--host-id","cli-host","--evidence",str(source),"--verifier","unused"]),2)
            output=self.root/"cli-report"
            self.assertEqual(c.main(["report","--db",str(self.db),"--output",str(output)]),2)
            self.assertTrue((output/"SHA256SUMS").is_file())
            self.assertEqual(c.main(["report","--db",str(self.db),"--output",str(output)]),1)
        bogus=self.root/"other.db";bogus.write_bytes(b"not sqlite")
        self.assertEqual(c.main(["status","--db",str(bogus)]),1)
        self.assertEqual(c.main(["init","--db",str(self.db),"--case-id","another"]),1)
