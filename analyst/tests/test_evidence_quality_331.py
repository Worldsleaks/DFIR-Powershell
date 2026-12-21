import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
import uuid
from artifacthog_analysis.ai_export import export_evidence, Chunks, Privacy
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.evidence_quality import assess, locator
from artifacthog_analysis.native_windows import lnk_header, inspect
from artifacthog_analysis.compare import compare
from test_timeline import fixture, fake_verify

class Quality331(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
    def test_quality_distinguishes_known_gaps(self):
        name="system/processes.jsonl"
        statuses={name:{"Status":"Partial"},"logs/classic/auth.log.tail":{"Status":"NoData"},"logs/classic/secure.tail":{"Status":"Skipped"}}
        result=assess("Linux",{name:(1,"x")},statuses,{name:{"status":"parsed"}},{},{name:2},{},lambda n:n,{name:"a"})
        families={x["family"]:x for x in result["families"]}
        self.assertEqual(families["volatile_processes"]["sources"][0]["disposition"],"partial")
        self.assertTrue(families["volatile_processes"]["has_interpreted_records"])
        self.assertEqual(families["authentication"]["sources"][0]["disposition"],"no_data")
        self.assertEqual(families["authentication"]["sources"][1]["disposition"],"skipped")
        self.assertEqual(families["authentication"]["sources"][2]["disposition"],"not_recorded")
    def test_standalone_export_clock_and_metadata(self):
        case=self.root/"case";fixture(case,"Linux",{
            "system/processes.jsonl":b'{"pid":1,"executable":"/tmp/SECRET_BINARY (deleted)","executable_deleted":true}\n',
            "enterprise/nginx-config.jsonl":b'{"path":"/etc/nginx/SECRET_FILE","kind":"file_metadata","inode":42,"ctime_utc":"2026-01-01T10:00:00Z","device":9,"hard_links":2,"content":"SECRET_VALUE"}\n',
            "logs/classic/auth.log.tail":b"2026-01-01T10:00:00Z host sshd[51]: Accepted publickey for synthetic from 192.0.2.1 port 1234 ssh2\n",
        })
        dest=self.root/"export"
        with Evidence(case,"unused",verify_fn=fake_verify) as e:export_evidence(e,dest)
        row=json.loads(next(dest.glob("processes_*.jsonl")).read_text().splitlines()[1])
        self.assertIsNone(row["timestamp_utc"]);self.assertIsNotNone(row["observation_utc"])
        self.assertIs(row["fields"]["executable_deleted"],True)
        self.assertEqual(row["evidence"]["locator"],"one_based_line_ordinal")
        text="".join(p.read_text() for p in dest.glob("*.json*"))
        for secret in ("SECRET_BINARY","SECRET_FILE","SECRET_VALUE","192.0.2.1"):self.assertNotIn(secret,text)
        index=json.loads((dest/"04_timeline_index.json").read_text())
        stats=next(c["time_index"] for c in index["chunks"] if c["file"].startswith("processes"))
        self.assertEqual(stats["collector_end_observation"]["count"],1)
        self.assertTrue((dest/"03_evidence_gaps.json").exists())
        self.assertTrue((dest/"ANALYSIS_PROMPT_ES.md").exists())
        self.assertIn("03_evidence_gaps.json",(dest/"SHA256SUMS").read_text())
        self.assertEqual(locator("Event Viewer/Security.evtx"),"evtx_record_ordinal")
    def test_chunk_count_budget(self):
        root=self.root/"chunks";root.mkdir()
        chunks=Chunks(root,{},65536,1,2*1024**2);chunks.max_chunks=2
        for i in range(3):chunks.write("system",{"record_kind":"inventory","i":i})
        chunks.close()
        self.assertEqual(len(chunks.index),2);self.assertEqual(chunks.omitted["system"],1)
    def test_lnk_header_native(self):
        header=bytearray(76);struct.pack_into("<I",header,0,76)
        header[4:20]=uuid.UUID("00021401-0000-0000-c000-000000000046").bytes_le
        struct.pack_into("<QQQ",header,28,133801632000000000,133801632000000010,133801632000000020)
        struct.pack_into("<I",header,52,55)
        raw=bytes(header)+b"SECRET_ARGUMENT_NOT_READ"
        rows=list(lnk_header(io.BytesIO(raw)))
        self.assertEqual(len(rows),3);self.assertEqual(rows[1][0]["fields"]["timestamp_kind"],"target_accessed")
        self.assertEqual(rows[0][0]["record"],29)
        src=self.root/"test.lnk";src.write_bytes(raw)
        out=self.root/"native";result=inspect(src,hashlib.sha256(raw).hexdigest(),"lnk-header",out)
        self.assertEqual(result["records"],3)
        self.assertNotIn("SECRET_ARGUMENT",(out/"native_events.jsonl").read_text())
        header[66]=1
        with self.assertRaises(ValueError):list(lnk_header(io.BytesIO(header)))
    def test_incremental_delta_no_removal_claim(self):
        a,b=self.root/"a",self.root/"b"
        fixture(a,"Windows",{"extra.txt":b"before"});fixture(b,"Windows")
        with Evidence(a,"unused",verify_fn=fake_verify) as old,Evidence(b,"unused",verify_fn=fake_verify) as new:
            r=compare(old,new,True)
        self.assertIn("extra.txt",r["removed_artifacts"])
        self.assertTrue(any(x["artifact"]=="extra.txt" and x["after"]=="NotRecorded" for x in r["collection_outcome_transitions"]))
        self.assertGreater(r["unchanged_artifact_count"],0)
