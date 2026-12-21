import ctypes as C
import io
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from corpus_327 import files,STAMP,FT,prefetch,shim_blob,amcache
from artifacthog_analysis import native_windows as nw
from artifacthog_analysis import windows_native_api as win
from artifacthog_analysis import registry_forensics as reg
from artifacthog_analysis.application_events import parse_application
from artifacthog_analysis.linux_events import auth_line,clock_context
from artifacthog_analysis.linux_replay import replay
from artifacthog_analysis.ai_export import export_evidence,digest
from artifacthog_analysis.ai_review import prepare,SCHEMA
from artifacthog_analysis.hypothesis_review import corroborate,PLAN
from artifacthog_analysis.evidence import Evidence
from test_timeline import fixture,fake_verify

class CorpusTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)
        self.data=files();self.expected=json.loads((Path(__file__).parent/"corpus/EXPECTED.json").read_text())
    def test_artifacts(self):
        for name,kind in (("Amcache.hve","amcache"),("SYSTEM-synthetic","shimcache"),("Shimcache.bin","shimcache-blob"),("CORPUS.pf","prefetch")):
            rows=list(nw.parse(io.BytesIO(self.data[name]),kind))
            exp=self.expected["scenarios"][name]
            self.assertEqual(len(rows),exp["records"],rows)
            row,error=rows[0];self.assertIsNone(error);self.assertEqual(row["event_type"],exp["event"]);self.assertEqual(row["time_basis"],exp["time_basis"]);self.assertEqual(row["timestamp"],STAMP)
        dirty=bytearray(amcache());dirty[4]=2
        with self.assertRaises(ValueError):list(nw.parse(io.BytesIO(dirty),"amcache"))
        damaged=bytearray(shim_blob());damaged[56:60]=bytes([255])*4
        self.assertIsNone(list(reg.shimcache_blob(damaged))[0][0])
        src=self.root/"amcache";src.write_bytes(amcache());out=self.root/"decoded"
        self.assertEqual(nw.inspect(src,digest(src),"amcache",out)["records"],1)
        self.assertNotIn("Synthetic",(out/"native_events.jsonl").read_text())
    def test_clocks_and_applications(self):
        legacy=self.data["auth-legacy.txt"].decode().strip()
        self.assertIsNone(auth_line(legacy)["timestamp"])
        v=auth_line(legacy,clock_context(2026,"+00:00"));self.assertEqual(v["timestamp"],STAMP);self.assertEqual(v["time_basis"],"operator_context")
        self.assertEqual(auth_line(self.data["auth-rfc5424.txt"].decode().strip())["timestamp"],STAMP)
        self.assertEqual(auth_line("2026-01-02 04:04:05+0100 synthetic sshd[100]: Failed password for test from 192.0.2.7 port 1234 ssh2")["timestamp"],STAMP)
        with self.assertRaises(ValueError):clock_context(2026,"+01:60")
        p=self.root/"legacy";p.write_text(legacy+"\n");result=replay([p],2026,"+00:00")
        self.assertEqual(result["sources"][0]["operator_context"],1);self.assertFalse(result["findings"])
        for src,kind,name in (("postgresql.log","postgresql","logs/apps/postgresql_postgresql-16-main.log.tail"),("mongodb.log","mongodb","logs/apps/mongodb_mongod.log.tail")):
            stamp,f=parse_application(name,self.data[src]);self.assertEqual(stamp,STAMP);self.assertEqual(f["application_kind"],kind);self.assertEqual(f["application_level"],self.expected["scenarios"][src]["application_level"]);self.assertNotIn("EXPORT",json.dumps(f))
    def packet(self,name,body):
        src=self.root/(name+"src");out=self.root/(name+"ai");packet=self.root/name
        fixture(src,"Linux",{"logs/classic/auth.log.tail":body},architecture="amd64",meta_extra={"ComputerName":name})
        with Evidence(src,"unused",verify_fn=fake_verify) as e:export_evidence(e,out)
        prepare(out,digest(out/"SHA256SUMS"),packet)
        return packet
    def test_additional_hypothesis(self):
        primary=self.packet("primary",self.data["auth-rfc5424.txt"])
        additional=self.packet("additional",b"2026-01-02T03:04:06Z synthetic sshd[101]: Failed password for test from 192.0.2.8 port 1235 ssh2\n")
        row=json.loads((primary/"review_events.jsonl").read_text().splitlines()[0])
        response=self.root/"response";response.write_text(json.dumps({"schema":SCHEMA,"hypotheses":[{"claim":"Observed candidate","evidence_ids":[row["reference_id"]],"alternative":"Authorized test","confidence":"low"}]}))
        plan=self.root/"plan";plan.write_text(json.dumps({"schema":PLAN,"tests":[{"hypothesis_index":1,"event_type":"log_event","start_utc":"2026-01-02T03:00:00Z","end_utc":"2026-01-02T04:00:00Z","support":{"action":"ssh_failure"},"counter":{"action":"ssh_success"},"min_count":1}]}))
        result=corroborate(primary,digest(primary/"SHA256SUMS"),response,additional,digest(additional/"SHA256SUMS"),plan,self.root/"result")
        self.assertEqual(result["results"][0]["status"],"supporting_observations");self.assertFalse(result["factual_accuracy_validated"])
        with self.assertRaises(ValueError):corroborate(primary,digest(primary/"SHA256SUMS"),response,primary,digest(primary/"SHA256SUMS"),plan,self.root/"same")
        duplicate=self.packet("duplicate",self.data["auth-rfc5424.txt"])
        result=corroborate(primary,digest(primary/"SHA256SUMS"),response,duplicate,digest(duplicate/"SHA256SUMS"),plan,self.root/"dup")
        self.assertEqual(result["results"][0]["status"],"insufficient_evidence");self.assertGreater(result["overlap_excluded"],0)
    def test_srum_mapping(self):
        class FakeJet:
            def rows(self,ses,db,name,columns):
                if name=="SruDbIdMapTable":yield 1,{"IdType":b"\x01","IdIndex":struct.pack("<i",3),"IdBlob":"CORPUS.EXE".encode("utf-16-le")}
                else:yield 1,{"AutoIncId":struct.pack("<i",4),"TimeStamp":struct.pack("<d",46024.0),"AppId":struct.pack("<i",3),"BytesSent":struct.pack("<q",100),"BytesRecvd":struct.pack("<q",20)}
        row,err=next(win.srum_rows(FakeJet(),0,0));self.assertIsNone(err);self.assertEqual(row["fields"]["bytes_sent"],"100");self.assertEqual(row["time_basis"],"provider_aggregate")
    @unittest.skipUnless(os.name=="nt","requires Windows native ESENT API")
    def test_native_srum(self):
        # Create a clean synthetic database using the same OS engine, with NO real SRUM data.
        jet=win.Jet();H,U,I,P,W=win.H,win.U,win.I,win.P,win.W
        work=self.root/"jet";work.mkdir();path=work/"test.edb"
        instance=H();ses=H();db=U()
        jet.page_size(8192)
        jet.call("JetCreateInstanceW",[C.POINTER(H),W],C.byref(instance),"Corpus-"+self.root.name)
        try:
            for k,v,t in ((0,0,str(work)+os.sep),(1,0,str(work/"temp.edb")),(2,0,str(work)+os.sep),(34,0,"off")):
                jet.call("JetSetSystemParameterW",[C.POINTER(H),H,U,H,W],C.byref(instance),0,k,v,t)
            jet.call("JetInit",[C.POINTER(H)],C.byref(instance))
            jet.call("JetBeginSessionW",[H,C.POINTER(H),W,W],instance,C.byref(ses),None,None)
            jet.call("JetCreateDatabaseW",[H,W,W,C.POINTER(U),U],ses,str(path),None,C.byref(db),0)
            for name,columns in (
                ("SruDbIdMapTable",[("IdType",2,b"\x01"),("IdIndex",4,struct.pack("<i",3)),("IdBlob",11,"CORPUS.EXE".encode("utf-16-le"))]),
                (win.NETWORK,[("AutoIncId",4,struct.pack("<i",1)),("TimeStamp",8,struct.pack("<d",46024.0)),("AppId",4,struct.pack("<i",3)),("BytesSent",15,struct.pack("<q",100)),("BytesRecvd",15,struct.pack("<q",20))])
            ):
                table=H()
                jet.call("JetCreateTableW",[H,U,W,U,U,C.POINTER(H)],ses,db,name,16,100,C.byref(table))
                ids=[]
                for name_,typ,raw in columns:
                    col=win.Column();col.cbStruct=C.sizeof(win.Column);col.coltyp=typ
                    colid=U();jet.call("JetAddColumnW",[H,H,W,P,P,U,C.POINTER(U)],ses,table,name_,C.byref(col),None,0,C.byref(colid));ids.append((colid,raw))
                jet.call("JetBeginTransaction",[H],ses)
                jet.call("JetPrepareUpdate",[H,H,U],ses,table,0)
                for cid,raw in ids:
                    buf=C.create_string_buffer(raw);jet.call("JetSetColumn",[H,H,U,P,U,U,P],ses,table,cid,buf,len(raw),0,None)
                jet.call("JetUpdate",[H,H,P,U,P],ses,table,None,0,None)
                jet.call("JetCommitTransaction",[H,U],ses,0)
                jet.call("JetCloseTable",[H,H],ses,table)
            jet.call("JetCloseDatabase",[H,U,U],ses,db,0)
            jet.call("JetDetachDatabaseW",[H,W],ses,str(path))
            jet.call("JetEndSession",[H,U],ses,0)
        finally:jet.call("JetTerm",[H],instance)
        with path.open("rb") as source:rows=list(win.srum(source))
        self.assertEqual(len(rows),1,rows);row,error=rows[0];self.assertIsNone(error);self.assertEqual(row["fields"]["image"],"CORPUS.EXE");self.assertEqual(row["fields"]["bytes_received"],"20")
    @unittest.skipUnless(os.name=="nt","requires Windows native XPRESS API")
    def test_native_mam(self):
        u=C.c_ulong;ptr=C.c_void_p;dll=win.win_dll("ntdll.dll")
        w=dll.RtlGetCompressionWorkSpaceSize;w.argtypes=[C.c_ushort,C.POINTER(u),C.POINTER(u)];w.restype=C.c_long
        a,b=u(),u();self.assertEqual(w(4,C.byref(a),C.byref(b)),0)
        data=prefetch();src=C.create_string_buffer(data);out=C.create_string_buffer(4096);work=C.create_string_buffer(a.value);size=u()
        fn=dll.RtlCompressBuffer;fn.argtypes=[C.c_ushort,ptr,u,ptr,u,u,C.POINTER(u),ptr];fn.restype=C.c_long
        self.assertEqual(fn(4,src,len(data),out,len(out),4096,C.byref(size),work),0)
        mam=b"MAM\x04"+struct.pack("<I",len(data))+out.raw[:size.value]
        self.assertEqual(win.unpack_mam(mam),data)
        rows=list(nw.prefetch(io.BytesIO(mam)));self.assertEqual(rows[0][0]["timestamp"],STAMP);self.assertTrue(rows[0][0]["fields"]["compressed_mam"])
if __name__=="__main__":unittest.main()
