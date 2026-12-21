"""Synthetic source catalog, review-copy and streaming regressions."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from artifacthog_analysis import artifact_catalog as cat
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.linux_replay import replay
from artifacthog_analysis.detections import analyze
from artifacthog_analysis.timeline import build_timeline
from test_timeline import fixture, fake_verify

class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
    def test_derived_and_review_copy(self):
        source=self.root/"source"
        fixture(source,extra={"synthetic.csv":b"a,b\n1,2\n"})
        def verified(*a):return Evidence(*a,verify_fn=fake_verify)
        with patch.object(cat,"Evidence",verified):
            catalog=cat.load_inventory(source,"unused")
            row=next(x for x in catalog["artifacts"] if x["path"]=="synthetic.csv")
            self.assertTrue(row["review_required"])
            self.assertEqual(row["sha256"],hashlib.sha256(b"a,b\n1,2\n").hexdigest())
            dest=self.root/"review"
            cat.review_copy(source,"unused",None,row["path"],dest,row["sha256"])
            self.assertEqual((dest/"artifact.csv").read_bytes(),b"a,b\n1,2\n")
            self.assertTrue(json.loads((dest/"provenance.json").read_text())["raw_unredacted"])
            with self.assertRaises(ValueError):cat.review_copy(source,"unused",None,row["path"],source/"inside")
            with self.assertRaises(ValueError):cat.review_copy(source,"unused",None,row["path"],self.root/"wrong","0"*64)
            with self.assertRaises(ValueError):cat.review_copy(source,"unused",None,row["path"],dest)

    def test_sealed_catalog_crosscheck(self):
        import csv
        source=self.root/"sealed";fixture(source,"Linux")
        with Evidence(source,"unused",verify_fn=fake_verify) as e:
            derived=cat.inventory(e)
        raw=json.dumps({"schema":"artifacthog.artifact_catalog/1","platform":"Linux","artifacts":derived["artifacts"]}).encode()
        # Catalog is sealed as metadata, not a separately executed collector.
        def reseal(payload):
            (source/cat.CATALOG).write_bytes(payload)
            manifest=source/"manifest.sha256.csv"
            with manifest.open(newline="") as f:rows=[r for r in csv.reader(f) if r[0]!=cat.CATALOG]
            rows.append([cat.CATALOG,len(payload),hashlib.sha256(payload).hexdigest()])
            with manifest.open("w",newline="") as f:csv.writer(f).writerows(rows)
        reseal(raw)
        with Evidence(source,"unused",verify_fn=fake_verify) as e:
            self.assertEqual(cat.inventory(e)["catalog_source"],"sealed")
        bad=json.loads(raw);bad["artifacts"][0]["bytes"]+=1;reseal(json.dumps(bad).encode())
        with Evidence(source,"unused",verify_fn=fake_verify) as e:
            with self.assertRaises(ValueError):cat.inventory(e)

    def test_oversized_physical_line_drained(self):
        path=self.root/"input.txt"
        good=b"Jan  5 09:00:00 lab sshd[100]: Failed password for sample from 192.0.2.10 port 1234 ssh2\n"
        data=b"x"*50000+b"\n"+good
        path.write_bytes(data);result=replay([path])
        self.assertEqual(result["sources"][0]["lines"],2)
        self.assertEqual(result["sources"][0]["oversized"],1)
        self.assertEqual(result["events"][0]["source"]["record"],2)
        self.assertEqual(result["events"][0]["source"]["sha256"],hashlib.sha256(data).hexdigest())
        self.assertTrue(result["budget_limited"])

    def test_linux_mining_name_and_container_persistence(self):
        root=self.root/"linux"
        fixture(root,"Linux",{
            "system/processes.jsonl":b'{"pid":1,"name":"xmrig","executable":"/usr/bin/xmrig"}\n{"pid":2,"name":"notxmrig","executable":"/usr/bin/notxmrig"}\n',
            "persistence/system-files.jsonl":b'{"path":"/etc/containers/systemd/demo.container","mode":"-rw-rw-rw-","uid":0,"size":4}\n'
        },architecture="amd64")
        with Evidence(root,"unused",verify_fn=fake_verify) as e:
            result=analyze(e,build_timeline(e))
        self.assertEqual({f["rule_id"] for f in result["findings"]},{"AH-LNX-002","AH-LNX-009"})
        self.assertEqual(len(result["findings"]),2)
