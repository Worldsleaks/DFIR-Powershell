import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from artifacthog_analysis.enterprise import build_bundle
from artifacthog_analysis.multihost import investigate
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.ai_export import ip_scope
from test_timeline import fixture, fake_verify, digest
from test_casework import connection

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

class MultiHost333(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
    def create(self, specs):
        sources=[]
        for i,(host,platform,extra) in enumerate(specs):
            path=self.root/f"raw-{i}"
            records=fixture(path,platform,extra,meta_extra={"ComputerName":f"sensitive-host-{i}"})
            sources.append({"path":path.name,"host_id":host,"sha256":digest(records["manifest.sha256.csv"])})
        manifest=self.root/"manifest.json"
        manifest.write_text(json.dumps({"schema":"artifacthog.enterprise.case/1","case_id":"sensitive-case","sources":sources}))
        out=self.root/"bundle"
        build_bundle(manifest,"unused",out,factory=lambda *args:Evidence(*args,verify_fn=fake_verify))
        return out
    def mixed(self):
        return self.create([
            ("secret-win","Windows",{"System Information/Active Connections.csv":connection("8.8.8.8","2026-01-01T10:01:00Z")}),
            ("secret-linux","Linux",{"logs/classic/auth.log.tail":b"2026-01-01T10:02:00Z host sshd[51]: Accepted publickey for SECRET_USER from 8.8.8.8 port 1234 ssh2\n"})])
    def link_data(self,out):
        return json.loads((out/"02_candidate_links.json").read_text())["links"]
    def reseal(self,bundle,child=None):
        if child:
            root=bundle/child
            (root/"SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in sorted(root.iterdir()) if p.is_file() and p.name!="SHA256SUMS"))
        (bundle/"SHA256SUMS").write_text("".join(f"{sha(p)}  {p.relative_to(bundle).as_posix()}\n" for p in sorted(bundle.rglob("*")) if p.is_file() and p!=bundle/"SHA256SUMS"))
        return sha(bundle/"SHA256SUMS")
    def test_mixed_cross_host_candidate_and_review(self):
        bundle=self.mixed();out=self.root/"out";expected=sha(bundle/"SHA256SUMS")
        r=investigate(bundle,expected,out,"lateral-movement",120)
        self.assertEqual(len(r["hosts"]),2);self.assertEqual(r["candidate_links"],1)
        link=self.link_data(out)[0]
        self.assertEqual(link["gap_seconds"],60)
        self.assertEqual(link["type"],"shared_peer_ip_source_time")
        for item in link["references"]:
            ref=item["reference"]
            rows=(bundle/ref["acquisition"]/ref["chunk"]).read_text().splitlines()
            self.assertEqual(json.loads(rows[ref["chunk_row"]-1])["evidence"]["sha256"],ref["artifact_sha256"])
        plan=json.loads((out/"01_acquisition_plans.json").read_text())
        self.assertEqual({p["platform"] for p in plan["plans"]},{"Windows","Linux"})
        self.assertTrue(all(not p["execution_authorized"] for p in plan["plans"]))
        self.assertFalse(r["execution_authorized"])
        for p in out.iterdir():
            data=p.read_text()
            for secret in ("8.8.8.8","SECRET_USER","secret-win","sensitive-host","sensitive-case"):self.assertNotIn(secret,data)
        for line in (out/"SHA256SUMS").read_text().splitlines():
            h,n=line.split("  ",1);self.assertEqual(sha(out/n),h)
        other=self.root/"other"
        investigate(bundle,expected,other,"lateral-movement",120)
        self.assertEqual((out/"02_candidate_links.json").read_bytes(),(other/"02_candidate_links.json").read_bytes())
        narrow=self.root/"narrow"
        self.assertEqual(investigate(bundle,expected,narrow,"general",30)["candidate_links"],0)
    def test_single_host_rejected_and_repeat_host_not_linked(self):
        f={"System Information/Active Connections.csv":connection()}
        bundle=self.create([("a","Windows",f),("a","Windows",f)])
        with self.assertRaises(ValueError):investigate(bundle,sha(bundle/"SHA256SUMS"),self.root/"out")
    def test_shared_hash_inventory_and_overlap(self):
        def row(path):
            return json.dumps({"path":path,"mode":"-rw-r--r--","sha256":"a"*64,"size":4}).encode()+b"\n"
        bundle=self.create([("a","Linux",{"persistence/system-files.jsonl":row("/etc/cron.d/a")}),
                            ("b","Linux",{"persistence/system-files.jsonl":row("/etc/cron.d/b")}),
                            ("a","Linux",{"persistence/system-files.jsonl":row("/etc/cron.d/c")})])
        result=investigate(bundle,sha(bundle/"SHA256SUMS"),self.root/"out","cryptomining")
        self.assertEqual(len(result["hosts"]),2);self.assertEqual(result["acquisitions"],3)
        link=self.link_data(self.root/"out")[0];self.assertEqual(link["type"],"shared_file_content_hash_inventory")
        self.assertIsNone(link["gap_seconds"]);self.assertEqual(result["candidate_links"],1)
        self.assertTrue(all(x["time_basis"]=="inventory_only" for x in link["references"]))
    def test_tampering_parent_child_and_context(self):
        bundle=self.mixed();expected=sha(bundle/"SHA256SUMS")
        path=bundle/"acquisition_001"/"00_case_context.json"
        obj=json.loads(path.read_text());obj["host"]="host-"+"a"*20;path.write_text(json.dumps(obj))
        for digest_ in (expected,self.reseal(bundle),self.reseal(bundle,"acquisition_001")):
            with self.assertRaises(ValueError):investigate(bundle,digest_,self.root/"bad")
        self.assertFalse((self.root/"bad").exists())
    def test_changing_row_digest_rejected_even_if_resealed(self):
        bundle=self.mixed();child=bundle/"acquisition_001"
        name=next(child.glob("network_*.jsonl"));lines=name.read_text().splitlines();obj=json.loads(lines[1]);obj["evidence"]["sha256"]="f"*64
        lines[1]=json.dumps(obj);name.write_text("\n".join(lines)+"\n")
        catalog=child/"02_artifact_index.json";obj=json.loads(catalog.read_text())
        for c in obj["chunks"]:
            if c["file"]==name.name:c["sha256"]=sha(name)
        catalog.write_text(json.dumps(obj))
        with self.assertRaises(ValueError):investigate(bundle,self.reseal(bundle,child.name),self.root/"bad")
    def test_clock_scope_and_limits(self):
        self.assertEqual(ip_scope("127.0.0.1"),"excluded");self.assertEqual(ip_scope("224.0.0.1"),"excluded")
        self.assertEqual(ip_scope("10.0.0.5"),"non_global");self.assertEqual(ip_scope("8.8.8.8"),"global")
        bundle=self.create([("a","Windows",{"System Information/Active Connections.csv":connection("127.0.0.1","2026-01-01T10:01:00Z")}),
                            ("b","Windows",{"System Information/Active Connections.csv":connection("127.0.0.1","2026-01-01T10:02:00Z")})])
        expected=sha(bundle/"SHA256SUMS")
        r=investigate(bundle,expected,self.root/"out")
        self.assertEqual(r["candidate_links"],0)
        with patch("artifacthog_analysis.multihost.MAX_RETAINED",2):
            r=investigate(bundle,expected,self.root/"limited")
            self.assertTrue(r["limited"]);self.assertLessEqual(r["timeline_records"],2)
        with patch("artifacthog_analysis.multihost.MAX_ROWS",1):
            with self.assertRaises(ValueError):investigate(bundle,expected,self.root/"cap")
    def test_older_unclassified_peer_is_not_correlated(self):
        bundle=self.mixed();child=bundle/"acquisition_001";name=next(child.glob("network_*.jsonl"))
        lines=name.read_text().splitlines()
        for i in range(1,len(lines)):
            r=json.loads(lines[i]);r.pop("peer_ip_scopes",None);lines[i]=json.dumps(r)
        name.write_text("\n".join(lines)+"\n")
        cat=child/"02_artifact_index.json";obj=json.loads(cat.read_text())
        for c in obj["chunks"]:
            if c["file"]==name.name:c["sha256"]=sha(name)
        cat.write_text(json.dumps(obj))
        self.assertEqual(investigate(bundle,self.reseal(bundle,child.name),self.root/"out")["candidate_links"],0)

    def test_non_source_time_and_identical_artifact_do_not_link(self):
        bundle=self.create([("a","Windows",{"System Information/Active Connections.csv":connection("8.8.8.8","")}),
                            ("b","Windows",{"System Information/Active Connections.csv":connection("8.8.8.8","2026-01-01T10:01:00Z")})])
        out=self.root/"out";r=investigate(bundle,sha(bundle/"SHA256SUMS"),out)
        self.assertEqual(r["candidate_links"],0)
        rows=[json.loads(line) for line in (out/"03_timeline.jsonl").read_text().splitlines()[1:]]
        self.assertTrue(any(x["time_basis"]=="collector_end_observation" and x["timestamp_utc"] is None for x in rows))
        from artifacthog_analysis.multihost import correlate
        ref={"host":"a","artifact_sha256":"a"*64,"acquisition":"acquisition_001","chunk":"network_0001.jsonl","chunk_row":2}
        data={"timestamp_utc":"2026-01-01T10:01:00Z","reference":ref}
        other={"timestamp_utc":"2026-01-01T10:02:00Z","reference":{**ref,"host":"b","acquisition":"acquisition_002"}}
        links,_,excluded=correlate({"ip-abc":[data,other]}, {}, 120)
        self.assertEqual(links,[]);self.assertEqual(excluded,1)
