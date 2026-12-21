import csv
import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from artifacthog_analysis.evidence import Evidence, safe_output
from artifacthog_analysis.timeline import build_timeline, timestamp

def digest(data):
    return hashlib.sha256(data).hexdigest()

def fixture(root, platform="Windows"):
    root.mkdir()
    meta={"EvidenceSchemaVersion":"1.0.0","Platform":platform,"Version":"2.4.0-rc.1","CaseId":"SYNTHETIC",
          "ComputerName":"test","Elevated":False,"StartedUtc":"2026-01-01T10:00:00Z",
          "CollectionEndedUtc":"2026-01-01T10:03:00Z","Status":"CompletedWithRecordedOutcomes",
          "Outcomes":[{"Name":"Collected","Count":2}] if platform=="Windows" else {"Collected":2}}
    records={"acquisition.json":json.dumps(meta).encode(),"ArtifactHog.log":b"synthetic"}
    if platform=="Windows":
        records.update({"System Information/Processes.csv":b"Name,ProcessId,ParentProcessId,CreationDate\nparent,10,0,2026-01-01T10:00:00Z\nchild,11,10,01/01/2026 10:01:00\n",
                        "System Information/Active Connections.csv":b"OwningProcess,CreationTime,LocalAddress,RemoteAddress,LocalPort,RemotePort,State\n11,2026-01-01T10:01:00Z,192.0.2.1,192.0.2.2,1234,443,Established\n"})
    else:
        records.update({"system/processes.jsonl":b'{"pid":10,"ppid":"0","name":"parent"}\n{"pid":11,"ppid":"10","name":"child"}\n',
                        "logs/journal.txt":b"2026-01-01T10:00:00+0000 synthetic SECRET_DO_NOT_EXPORT\nDec 31 00:01:00 no year\n"})
    status=io.StringIO();w=csv.writer(status);w.writerow(["Artifact","Source","Status","StartedUtc","EndedUtc","Bytes","Detail"])
    for name in list(records)[2:]:
        w.writerow([name,"fixture","Collected",meta["StartedUtc"],meta["CollectionEndedUtc"],len(records[name]),""])
    records["acquisition-status.csv"]=status.getvalue().encode()
    manifest=io.StringIO();w=csv.writer(manifest);w.writerow(["Path","Bytes","SHA256"])
    for name,data in sorted(records.items()):
        w.writerow([name,len(data),digest(data)])
    records["manifest.sha256.csv"]=manifest.getvalue().encode()
    for name,data in records.items():
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
    return records

def fake_verify(binary,path,expected):
    if path.is_file():
        with zipfile.ZipFile(path) as z:
            meta=json.loads(z.read("acquisition.json"))
        h=digest(path.read_bytes())
    else:
        meta=json.loads((path/"acquisition.json").read_bytes());h=digest((path/"manifest.sha256.csv").read_bytes())
    if expected and expected!=h:
        raise ValueError("wrong digest")
    return {"verified":True,"platform":meta["Platform"],"input_sha256":h,"digest_compared":bool(expected)}

class TimelineTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.base=Path(self.temp.name)
    def test_windows(self):
        root=self.base/"case";fixture(root)
        with Evidence(root,"unused",verify_fn=fake_verify) as e:
            result=build_timeline(e)
        self.assertEqual(len(result["events"]),3)
        self.assertEqual(len(result["correlations"]),2)
        self.assertEqual(next(x for x in result["events"] if x["fields"].get("name")=="child")["time_basis"],"collector_end_observation")
        self.assertTrue(all(len(x["source"]["sha256"])==64 for x in result["events"]))
    def test_linux_zip(self):
        records=fixture(self.base/"case","Linux");archive=self.base/"case.zip"
        with zipfile.ZipFile(archive,"w") as z:
            for name,data in records.items():z.writestr(name,data)
        with Evidence(archive,"unused",digest(archive.read_bytes()),verify_fn=fake_verify) as e:
            result=build_timeline(e)
        self.assertEqual(len(result["events"]),3)
        self.assertEqual(len(result["correlations"]),1)
        self.assertNotIn("SECRET_DO_NOT_EXPORT",json.dumps(result))
        self.assertTrue(result["digest_compared"])
        self.assertTrue(any("omitted" in x["reason"] for x in result["warnings"]))
    def test_tamper_after_verify(self):
        root=self.base/"case";fixture(root)
        with Evidence(root,"unused",verify_fn=fake_verify) as e:
            (root/"System Information/Processes.csv").write_bytes(b"tamper")
            with self.assertRaises(ValueError):e.read("System Information/Processes.csv")
    def test_output_scope(self):
        root=self.base/"case";fixture(root)
        with self.assertRaises(ValueError):safe_output(root/"new.json",root)
    def test_time_requires_timezone(self):
        self.assertIsNone(timestamp("2026-01-01T10:00:00"))
        self.assertEqual(timestamp("2026-01-01T11:00:00+01:00"),"2026-01-01T10:00:00.000000Z")
    @unittest.skipUnless(os.environ.get("ARTIFACTHOG_VERIFY"),"compiled verifier required")
    def test_actual_verifier(self):
        root=self.base/"case";records=fixture(root)
        expected=digest(records["manifest.sha256.csv"])
        with Evidence(root,os.environ["ARTIFACTHOG_VERIFY"],expected) as e:
            self.assertEqual(len(build_timeline(e)["events"]),3)
        archive=self.base/"case.zip"
        with zipfile.ZipFile(archive,"w") as z:
            for name,data in records.items():z.writestr(name,data)
        with Evidence(archive,os.environ["ARTIFACTHOG_VERIFY"],digest(archive.read_bytes())) as e:
            self.assertEqual(len(build_timeline(e)["events"]),3)
        (root/"System Information/Processes.csv").write_bytes(b"changed")
        with self.assertRaises(ValueError):Evidence(root,os.environ["ARTIFACTHOG_VERIFY"])
