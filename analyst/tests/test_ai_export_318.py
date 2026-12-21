import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from artifacthog_analysis.ai_export import export_evidence, main
from artifacthog_analysis.evidence import Evidence, EvidenceIntegrityError
from test_timeline import fixture, fake_verify

class AIReady(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.case=self.root/"case"
        fixture(self.case,"Linux",{
            "logs/classic/auth.log.tail":b"2026-01-01T10:01:00Z host sshd[51]: Accepted publickey for synthetic_account from 192.0.2.45 port 1234 ssh2\n",
            "system/local-accounts.jsonl":b'{"kind":"user","name":"synthetic_account","uid":"1000","gid":"1000","home":"/home/synthetic_account","password":"NEVER_EXPORT_SECRET"}\n',
            "software/dpkg.tsv":b"fixture\t1.2\tamd64\tii\n",
            "persistence/system-files.jsonl":b'{"path":"/etc/systemd/system/example.service","size":100,"unit_directives":{"User":["synthetic_account"],"Environment":["NEVER_EXPORT_SECRET"]}}\n'})
    def evidence(self):return Evidence(self.case,"unused",verify_fn=fake_verify)
    def test_derivatives_and_checksums(self):
        out=self.root/"ai"
        before=hashlib.sha256((self.case/"manifest.sha256.csv").read_bytes()).hexdigest()
        with self.evidence() as e:result=export_evidence(e,out,chunk_records=1)
        self.assertGreater(result["chunks"],3)
        self.assertFalse((out/"INCOMPLETE").exists())
        self.assertEqual(before,hashlib.sha256((self.case/"manifest.sha256.csv").read_bytes()).hexdigest())
        text="".join(p.read_text() for p in out.glob("*.jsonl"))
        self.assertNotIn("192.0.2.45",text)
        self.assertNotIn("synthetic_account",text)
        self.assertNotIn("NEVER_EXPORT_SECRET",text)
        for p in out.glob("*.jsonl"):
            rows=[json.loads(line) for line in p.read_text().splitlines()]
            self.assertEqual(rows[0]["record_kind"],"chunk_context")
            self.assertEqual(len(rows),2)
            self.assertEqual(rows[0]["manifest_sha256"],before)
            self.assertIn("artifact_id",rows[1]["evidence"])
        for line in (out/"SHA256SUMS").read_text().splitlines():
            sha,name=line.split("  ",1);self.assertEqual(sha,hashlib.sha256((out/name).read_bytes()).hexdigest())
        self.assertIn("README_AI_ES.md",(out/"SHA256SUMS").read_text())
        auth=json.loads(next(out.glob("authentication_*.jsonl")).read_text().splitlines()[1])
        identity=json.loads(next(out.glob("identity_*.jsonl")).read_text().splitlines()[1])
        self.assertEqual(auth["fields"]["account"],identity["fields"]["name_account"])
        self.assertEqual(auth["fields"]["action"],"ssh_success")
        self.assertTrue(list(out.glob("software_*.jsonl")))
        self.assertTrue(list(out.glob("persistence_*.jsonl")))
    def test_identifiers_optin(self):
        with self.evidence() as e:export_evidence(e,self.root/"approved",identifiers=True)
        text="".join(p.read_text() for p in (self.root/"approved").glob("*.jsonl"))
        self.assertIn("192.0.2.45",text);self.assertIn("synthetic_account",text)
        self.assertNotIn("NEVER_EXPORT_SECRET",text)
        with self.assertRaises(SystemExit) as exc:main([str(self.case),"--verifier","unused","--output",str(self.root/"x"),"--include-identifiers"])
        self.assertEqual(exc.exception.code,2)
    def test_tampering_not_exported(self):
        with self.evidence() as e:
            p=self.case/"logs/classic/auth.log.tail";p.write_bytes(p.read_bytes().replace(b"Accepted",b"Replaced"))
            with self.assertRaises(EvidenceIntegrityError):export_evidence(e,self.root/"failed")
        self.assertTrue((self.root/"failed"/"INCOMPLETE").is_file())
        self.assertFalse((self.root/"failed"/"SHA256SUMS").exists())
    def test_large_event_export_is_independent_of_gui_cap(self):
        p=self.root/"large"
        fixture(p,"Linux",{"system/processes.jsonl":b'{"pid":1}\n'*21000})
        with Evidence(p,"unused",verify_fn=fake_verify) as e:
            result=export_evidence(e,self.root/"large-export",chunk_records=10000)
        self.assertEqual(result["rows"]["processes"],21000)
