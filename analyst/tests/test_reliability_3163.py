"""Synthetic regressions for forensic coverage and verified streaming."""
import csv
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from artifacthog_analysis.evidence import Evidence, EvidenceIntegrityError
from artifacthog_analysis.timeline import build_timeline
from artifacthog_analysis import artifact_catalog as cat
from test_timeline import fixture, fake_verify

class Reliability(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
    def evidence(self,p):
        return Evidence(p,"unused",verify_fn=fake_verify)
    def test_large_review_verified(self):
        p=self.root/"case"; data=b"x"*(33*1024**2)
        fixture(p,extra={"large.tsv":data})
        with self.evidence(p) as e:
            self.assertEqual(next(r for r in cat.inventory(e)["artifacts"] if r["path"]=="large.tsv")["format"],"tsv")
            with e.open_verified("large.tsv") as f:
                self.assertEqual(hashlib.file_digest(f,"sha256").hexdigest(),hashlib.sha256(data).hexdigest())
        with patch.object(cat,"Evidence",lambda *a: self.evidence(a[0])):
            cat.review_copy(p,"unused",None,"large.tsv",self.root/"copy")
        self.assertEqual((self.root/"copy"/"artifact.tsv").stat().st_size,len(data))
    def test_fair_budget(self):
        p=self.root/"case"; fixture(p,"Linux",{
            "system/processes.jsonl":b'{"pid":1}\n'*20001,
            "logs/classic/auth.log.tail":b"2026-01-01T10:01:00Z host sshd[123]: Accepted publickey for test from 192.0.2.45 port 1234 ssh2\n"})
        with self.evidence(p) as e: t=build_timeline(e)
        self.assertTrue(t["analysis_limited"])
        self.assertEqual(t["coverage"]["logs/classic/auth.log.tail"]["events"],1)
        self.assertLessEqual(len(t["events"]),20000)
    def test_unavailable_explicit(self):
        p=self.root/"case"; fixture(p,"Linux")
        status=p/"acquisition-status.csv"
        with status.open("a",newline="") as f:csv.writer(f).writerow(["logs/classic/auth.log.tail","fixture","Unavailable","2026-01-01T10:00:00Z","2026-01-01T10:00:02Z","0","inaccessible"])
        manifest=p/"manifest.sha256.csv"
        with manifest.open(newline="") as f: rows=list(csv.reader(f))
        data=status.read_bytes()
        for row in rows:
            if row[0]==status.name:row[1:]=[str(len(data)),hashlib.sha256(data).hexdigest()]
        with manifest.open("w",newline="") as f:csv.writer(f).writerows(rows)
        with self.evidence(p) as e:
            t=build_timeline(e); c=cat.inventory(e)
        self.assertTrue(t["collection_limited"])
        self.assertTrue(any(r["status"]=="Unavailable" and not r["sealed"] for r in c["acquisition_outcomes"]))
    def test_stream_tamper(self):
        p=self.root/"case";fixture(p,extra={"synthetic.csv":b"a,b\n1,2\n"})
        with self.evidence(p) as e:
            (p/"synthetic.csv").write_bytes(b"a,b\n1,3\n")
            with self.assertRaises(EvidenceIntegrityError):
                with e.open_verified("synthetic.csv"):self.fail("unverified bytes exposed")
