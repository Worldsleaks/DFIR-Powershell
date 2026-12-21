import os
import json
import tempfile
import unittest
import shutil
import subprocess
import zipfile
from pathlib import Path
from unittest.mock import patch
from test_timeline import fixture,fake_verify,digest
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.timeline import build_timeline
from artifacthog_analysis.evtx import parse_xml,decode_bytes
from artifacthog_analysis.sigma import evaluate
from artifacthog_analysis.misp import enrich
from artifacthog_analysis.compare import compare
from artifacthog_analysis.export import write_exports

XML='<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><EventRecordID>42</EventRecordID><TimeCreated SystemTime="2026-01-01T10:00:00Z"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData><Data Name="Image">C:\\Windows\\test.exe</Data><Data Name="CommandLine">SECRET</Data></EventData></Event>'
RULE="""title: Synthetic process
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    EventID: 1
    Image|endswith: test.exe
  filter:
    Image|contains: ignored
  condition: selection and not filter
"""
class Advanced(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.base=Path(self.temp.name)
    def evidence(self,name="case",**kwargs):
        path=self.base/name;fixture(path,**kwargs)
        return Evidence(path,"unused",verify_fn=fake_verify)
    def test_native_xml_and_sigma(self):
        rec=parse_xml(XML);self.assertEqual(rec["fields"]["event_id"],1);self.assertNotIn("SECRET",json.dumps(rec))
        with self.assertRaises(ValueError):parse_xml('<!DOCTYPE x>'+XML)
        rec["record"]=1
        with self.evidence(extra={"Event Viewer/synthetic.evtx":b"fixture"}) as e,patch("artifacthog_analysis.evtx.decode_stream",return_value={"records":[rec],"omitted":0,"limited":False}):
            timeline=build_timeline(e)
        path=self.base/"rule.yml";path.write_text(RULE)
        result=evaluate(timeline,[path]);self.assertEqual(len(result["matches"]),1)
        self.assertFalse(result["unsupported_rules"])
        path.write_text(RULE.replace("selection and not filter","2 of selection*"))
        self.assertTrue(evaluate(timeline,[path])["unsupported_rules"])
        path.write_text(RULE.replace("EventID: 1","EventID: 1\n    EventID: 2"))
        self.assertTrue(evaluate(timeline,[path])["unsupported_rules"])
    @unittest.skipUnless(os.environ.get("ARTIFACTHOG_EVTX_FIXTURE"),"native Windows synthetic EVTX fixture required")
    def test_real_evtx(self):
        data=Path(os.environ["ARTIFACTHOG_EVTX_FIXTURE"]).read_bytes()
        parsed=decode_bytes(data)
        self.assertTrue(any(r["fields"]["event_id"]==731 for r in parsed["records"]))
    def test_linux_owner(self):
        extras={"system/processes.jsonl":b'{"pid":11,"start_ticks_since_boot":"42"}\n',
          "network/proc-tcp.txt":b"sl local_address rem_address st\n0: 0100007F:01BB 010200C0:0050 01 0 0 0 0 0 987\n",
          "network/socket-owners.jsonl":b'{"pid":11,"inode":"987","start_ticks_since_boot":"42","net_namespace":"net:[123]"}\n{"pid":12,"inode":"987","start_ticks_since_boot":"2","net_namespace":"net:[456]"}\n'}
        with self.evidence(platform="Linux",extra=extras,architecture="amd64",meta_extra={"ObservedScope":{"net":"net:[123]"}}) as e:
            t=build_timeline(e)
        self.assertEqual(len([v for v in t["events"] if v["type"]=="socket_owner"]),1)
        self.assertEqual({c["type"] for c in t["correlations"]},{"observed_socket_inode","observed_pid_start_ticks"})
        self.assertTrue(t["analysis_limited"])
    def test_misp_and_export(self):
        with self.evidence() as e:
            t=build_timeline(e)
            p=self.base/"misp.json";p.write_text(json.dumps({"response":[{"Event":{"id":"1","Attribute":[{"id":"2","type":"ip-dst","value":"192.0.2.2","to_ids":True},{"type":"domain","value":"192.0.2.2"}]}}]}))
            self.assertEqual(len(enrich(t,p)["matches"]),1)
            write_exports(t,self.base/"export",e.path)
        out=self.base/"export"
        self.assertTrue((out/"SHA256SUMS").is_file())
        self.assertIn("datetime",json.loads((out/"timesketch.jsonl").read_text().splitlines()[0]))
        self.assertIn("@timestamp",json.loads((out/"ecs.ndjson").read_text().splitlines()[0]))
    def test_compare(self):
        with self.evidence("a") as a,self.evidence("b",extra={"new.txt":b"new"}) as b:
            self.assertIn("new.txt",compare(a,b,True)["added_artifacts"])
            with self.assertRaises(ValueError):compare(a,b)
        with self.evidence("c",meta_extra={"ComputerName":"different"}) as c,self.evidence("d") as d:
            with self.assertRaises(ValueError):compare(c,d,True)
    def test_signature(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from artifacthog_analysis.custody import sign,verify_signature
        key=Ed25519PrivateKey.generate()
        priv=self.base/"private.pem";pub=self.base/"public.pem";sig=self.base/"manifest.sig"
        priv.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        pub.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
        with self.evidence() as e:
            sign(e,priv,sig)
            self.assertTrue(verify_signature(e,pub,sig)["valid"])
            sig.write_bytes(b"0"*64)
            with self.assertRaises(ValueError):verify_signature(e,pub,sig)
    def test_verified_descriptor_offset(self):
        import sys
        records=fixture(self.base/"case")
        archive=self.base/"case.zip"
        with zipfile.ZipFile(archive,"w") as z:
            for name,data in records.items():z.writestr(name,data)
        with Evidence(archive,"unused",verify_fn=fake_verify) as e:
            e.handle.seek(0)
            copied=subprocess.check_output([sys.executable,"-c","import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())"],stdin=e.handle)
            self.assertEqual(copied,archive.read_bytes())
    @unittest.skipUnless(os.environ.get("ARTIFACTHOG_AGE_REQUIRED"),"age and actual verifier required")
    def test_age_roundtrip(self):
        from artifacthog_analysis.custody import encrypt,decrypt
        key=self.base/"key.txt"
        subprocess.run(["age-keygen","-o",str(key)],check=True,capture_output=True)
        recipient=subprocess.check_output(["age-keygen","-y",str(key)],text=True).strip()
        records=fixture(self.base/"case")
        archive=self.base/"case.zip"
        with zipfile.ZipFile(archive,"w") as z:
            for name,data in records.items():z.writestr(name,data)
        age=Path(shutil.which("age")).resolve();verifier=os.environ["ARTIFACTHOG_VERIFY"]
        with Evidence(archive,verifier) as e:encrypt(e,age,recipient,self.base/"encrypted.age")
        decrypt(self.base/"encrypted.age",age,key,self.base/"decrypted.zip",verifier,digest(archive.read_bytes()))
        self.assertEqual(archive.read_bytes(),(self.base/"decrypted.zip").read_bytes())
