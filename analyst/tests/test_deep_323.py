import datetime as dt
import hashlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from artifacthog_analysis import native_windows as nw
from artifacthog_analysis.ai_export import export_evidence,digest
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.timeline import build_timeline
from artifacthog_analysis.chronoforge_bridge import handoff
from artifacthog_analysis.ai_review import prepare,verify_review,SCHEMA
from test_timeline import fixture,fake_verify

FT=134116992000000000 # test FILETIME; evaluate independently in expected assertion
WEB=b'8.8.8.8 - user [01/Jan/2026:11:12:13 +0100] "GET /private?token=SECRET HTTP/1.1" 200 50 "-" "secret-agent"\n'
def pf():
    b=bytearray(304);struct.pack_into("<I4s",b,0,26,b"SCCA");struct.pack_into("<I",b,12,len(b))
    name="SYNTH.EXE".encode("utf-16-le");b[16:16+len(name)]=name
    struct.pack_into("<I",b,84,304);struct.pack_into("<Q",b,128,FT);struct.pack_into("<I",b,208,3)
    return bytes(b)
def usn(version=2):
    refsize=8 if version==2 else 16;stampoff=16+2*refsize;nameoff=stampoff+24
    data="example.txt".encode("utf-16-le");pos=nameoff+4;n=(pos+len(data)+7)//8*8
    b=bytearray(n);struct.pack_into("<IHH",b,0,n,version,0);b[8:8+refsize]=b"A"*refsize
    struct.pack_into("<Q",b,stampoff,FT);struct.pack_into("<I",b,stampoff+8,0x100)
    struct.pack_into("<HH",b,nameoff,len(data),pos);b[pos:pos+len(data)]=data
    return bytes(b)
def mft():
    b=bytearray(1024);b[:4]=b"FILE";struct.pack_into("<HH",b,4,48,3);struct.pack_into("<H",b,16,5)
    struct.pack_into("<HHI",b,20,56,1,132)
    b[48:54]=b"XYabcd";b[510:512]=b"XY";b[1022:1024]=b"XY"
    struct.pack_into("<II",b,56,0x10,72);struct.pack_into("<IH",b,72,48,24)
    struct.pack_into("<Q",b,80,FT);struct.pack_into("<I",b,128,0xffffffff)
    return bytes(b)
class DeepTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)
    def test_native_formats(self):
        for kind,data in (("prefetch",pf()),("mft",mft()),("usn",usn()),("usn",usn(3))):
            rows=list(nw.parse(io.BytesIO(data),kind));self.assertEqual(len(rows),1,rows)
            row,err=rows[0];self.assertIsNone(err);self.assertEqual(row["timestamp"],nw.filetime(FT))
            self.assertEqual(row["record"],129 if kind=="prefetch" else 81 if kind=="mft" else 1)
        broken=bytearray(mft());broken[510]=0
        self.assertIn("fix-up",list(nw.mft(io.BytesIO(broken),1024,512))[0][1])
        with self.assertRaises(ValueError):list(nw.prefetch(io.BytesIO(b"MAM\x04")))
        malformed=bytearray(usn());struct.pack_into("<H",malformed,58,65534)
        self.assertIsNone(list(nw.usn(io.BytesIO(malformed)))[0][0])
    def test_native_offline_digest_and_csv(self):
        source=self.root/"collected.usn";source.write_bytes(usn())
        with self.assertRaises(ValueError):nw.inspect(source,"0"*64,"usn",self.root/"wrong")
        out=self.root/"native";result=nw.inspect(source,digest(source),"usn",out)
        self.assertEqual(result["records"],1);self.assertFalse(result["verified_acquisition"])
        self.assertNotIn("example.txt",(out/"native_events.jsonl").read_text())
        rows=list(nw.external_csv(io.BytesIO(b"TimestampUtc,Path,TimestampKind\n2026-01-01T00:00:00Z,C:/synthetic.exe,file_modified\n"),"shimcache-csv"))
        self.assertEqual(rows[0][0]["time_basis"],"artifact_timestamp")
    def test_verified_web_audit_and_prefetch(self):
        root=self.root/"linux"
        audit=b'type=SYSCALL msg=audit(1767225600.123:44): pid=21 ppid=2 uid=1000 auid=1000 success=yes exe="/usr/bin/test"\ntype=EXECVE msg=audit(1767225600.123:44): argc=1 a0="NEVER_EXPORT"\n'
        fixture(root,"Linux",{"logs/web/nginx_access.log.tail":WEB,"logs/classic/audit_audit.log.tail":audit},architecture="amd64")
        with Evidence(root,"unused",verify_fn=fake_verify) as e:
            result=build_timeline(e);ev=next(x for x in result["events"] if x["type"]=="web_event")
            self.assertEqual(ev["fields"]["http_status"],200);self.assertIn("same_audit_serial_record_group",{x["type"] for x in result["correlations"]})
            self.assertNotIn("NEVER_EXPORT",json.dumps(result))
        win=self.root/"win";fixture(win,extra={"Native Windows/Prefetch/SYNTH-12345678.pf":pf()})
        with Evidence(win,"unused",verify_fn=fake_verify) as e:
            event=next(x for x in build_timeline(e)["events"] if x["type"]=="prefetch_run")
            self.assertEqual(event["time_basis"],"artifact_timestamp")
    def test_bridge_and_review(self):
        root=self.root/"source";fixture(root,"Linux",{"logs/web/nginx_access.log.tail":WEB},architecture="amd64")
        ai=self.root/"ai"
        with Evidence(root,"unused",verify_fn=fake_verify) as e:export_evidence(e,ai)
        bridge=self.root/"bridge";summary=handoff(ai,digest(ai/"SHA256SUMS"),bridge)
        self.assertGreaterEqual(summary["events"],1)
        payload="".join(p.read_text() for p in bridge.glob("network_*.jsonl"))
        self.assertIn("web_event",payload);self.assertNotIn("SECRET",payload);self.assertNotIn("8.8.8.8",payload)
        packet=self.root/"packet";prepare(bridge,digest(bridge/"SHA256SUMS"),packet)
        row=json.loads((packet/"review_events.jsonl").read_text().splitlines()[0])
        response=self.root/"review.json"
        obj={"schema":SCHEMA,"hypotheses":[{"claim":"Candidate observation","confidence":"low","evidence_ids":[row["reference_id"]],"alternative":"Benign access"}]}
        response.write_text(json.dumps(obj));self.assertTrue(verify_review(packet,digest(packet/"SHA256SUMS"),response)["citation_binding_valid"])
        obj["hypotheses"][0]["evidence_ids"]=["AH:"+"0"*32];response.write_text(json.dumps(obj))
        with self.assertRaises(ValueError):verify_review(packet,digest(packet/"SHA256SUMS"),response)
        next(ai.glob("web_*.jsonl")).write_text("tampered")
        with self.assertRaises(ValueError):handoff(ai,digest(ai/"SHA256SUMS"),self.root/"reject")
if __name__=="__main__":unittest.main()
