"""Governance integrity, role transitions, disclosure minimization and citation binding."""
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from artifacthog_analysis.ai_export import digest, encoded, export_evidence
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.governance import TRUST, REQUEST, append_ledger, verify_ledger, prepare_share, resolve_citations
from test_timeline import fixture, fake_verify, digest as bytes_digest
from test_chronoforge_334 import reseal
from test_deep_323 import WEB

def test_roster(root):
    """Ephemeral synthetic keys, never part of a distributed fixture."""
    operators=[];keys={}
    for actor,roles in (("custodian-a",["custodian"]),("custodian-b",["custodian"]),("reviewer",["reviewer"]),("analyst",["analyst"])):
        key=Ed25519PrivateKey.generate()
        path=root/(actor+".pem")
        path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        keys[actor]=path
        operators.append({"actor":actor,"roles":roles,"public_key_hex":key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()})
    trust=root/"trust.json";trust.write_bytes(encoded({"schema":TRUST,"case_id":"SYNTHETIC-IR","operators":operators}))
    return trust,keys

class Governance335(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.trust,self.keys=test_roster(self.root);self.trust_sha=digest(self.trust)
        self.subject="a"*64;self.ledger=None;self.n=0
        raw=self.root/"raw"
        rec=fixture(raw,"Linux",{"logs/web/nginx_access.log.tail":WEB,"logs/classic/auth.log.tail":b"2026-01-01T10:02:00Z host sshd[51]: Accepted publickey for SECRET_USER from 8.8.8.8 port 1234 ssh2\n"},architecture="amd64")
        self.ai=self.root/"ai"
        with Evidence(raw,"unused",bytes_digest(rec["manifest.sha256.csv"]),verify_fn=fake_verify) as e:
            export_evidence(e,self.ai,chunk_records=2)
    def append(self,actor,action,**kw):
        self.n+=1;out=self.root/f"ledger-{self.n}.json"
        args={"previous":self.ledger,"previous_sha":digest(self.ledger) if self.ledger else None}
        args.update(kw)
        result=append_ledger(self.trust,self.trust_sha,self.keys[actor],actor,action,"ai_share",self.subject,out,**args)
        self.ledger=out
        return result
    def verify(self):
        return verify_ledger(self.ledger,digest(self.ledger),self.trust,self.trust_sha)
    def test_signed_custody_and_two_party_transfer(self):
        self.append("custodian-a","register");self.append("custodian-a","verify")
        self.append("reviewer","approve_share")
        offer=self.append("custodian-a","offer_transfer",recipient="custodian-b")
        self.assertEqual(self.verify()["subjects"][self.subject]["custodian"],"custodian-a")
        with self.assertRaises(ValueError):self.append("reviewer","approve_share")
        with self.assertRaises(ValueError):self.append("custodian-b","accept_transfer",related="f"*64)
        self.append("custodian-b","accept_transfer",related=offer["entry_sha256"])
        state=self.verify()["subjects"][self.subject]
        self.assertEqual(state["custodian"],"custodian-b");self.assertFalse(state["verified"]);self.assertIsNone(state["share_decision"])
        self.append("custodian-b","verify");self.append("reviewer","reject_share")
        self.append("analyst","ai_review",related="b"*64,decision="needs_review")
        self.assertEqual(self.verify()["entries"],8)
    def test_role_key_and_fork_anchors(self):
        with self.assertRaises(ValueError):self.append("analyst","register")
        self.append("custodian-a","register")
        with self.assertRaises(ValueError):append_ledger(self.trust,self.trust_sha,self.keys["custodian-b"],"custodian-a","verify","ai_share",self.subject,self.root/"wrong-key",previous=self.ledger,previous_sha=digest(self.ledger))
        with self.assertRaises(ValueError):verify_ledger(self.ledger,"f"*64,self.trust,self.trust_sha)
        with self.assertRaises(ValueError):verify_ledger(self.ledger,digest(self.ledger),self.trust,"f"*64)
        self.append("custodian-a","verify")
        with self.assertRaises(ValueError):self.append("custodian-a","approve_share")
        original=self.ledger.read_bytes();doc=json.loads(original)
        doc["entries"][0]["entry"]["recorded_utc"]="2025-01-01T00:00:00.000000Z";self.ledger.write_bytes(encoded(doc))
        with self.assertRaises(ValueError):self.verify()
        self.ledger.write_bytes(original);latest=digest(self.ledger)
        doc=json.loads(original);doc["entries"].pop();self.ledger.write_bytes(encoded(doc))
        with self.assertRaises(ValueError):verify_ledger(self.ledger,latest,self.trust,self.trust_sha)
    def test_cancel_pending_offer(self):
        self.append("custodian-a","register");self.append("custodian-a","verify")
        offer=self.append("custodian-a","offer_transfer",recipient="custodian-b")
        self.append("custodian-a","cancel_transfer",related=offer["entry_sha256"])
        with self.assertRaises(ValueError):self.append("custodian-b","accept_transfer",related=offer["entry_sha256"])
        self.assertIsNone(self.verify()["subjects"][self.subject]["pending"])
    def share(self,policy="minimal",suffix=""):
        share=self.root/("share"+suffix);private=self.root/("private"+suffix)
        result=prepare_share(self.ai,digest(self.ai/"SHA256SUMS"),share,private,policy)
        return share,private,result
    def rows(self,share):
        return [json.loads(line) for p in share.glob("*.jsonl") for line in p.read_text().splitlines()]
    def test_minimized_packet_separation_and_round_trip(self):
        share,private,result=self.share()
        rows=self.rows(share);self.assertEqual(len(rows),result["records"])
        self.assertTrue(all(x["schema"]=="artifacthog.governance.share/1" and x["timestamp_resolution"]=="hour" for x in rows))
        self.assertFalse(result["approved_for_disclosure"])
        self.assertTrue(any(x["timestamp_utc"] and x["timestamp_utc"].endswith(":00:00Z") for x in rows))
        self.assertTrue(any(x["observation_utc"] and not x["timestamp_utc"] for x in rows))
        text="".join(p.read_text() for p in share.iterdir())
        for secret in ("SECRET","8.8.8.8","auth.log","artifact_sha256","evidence_sha256","manifest_sha256","chunk_sha256","export_id","binding_key_hex"):
            self.assertNotIn(secret,text)
        req=self.root/"req.json";req.write_bytes(encoded({"schema":REQUEST,"citations":[rows[0]["reference_id"]]}))
        returned=resolve_citations(share,result["share_sha256"],private,result["private_sha256"],self.ai,digest(self.ai/"SHA256SUMS"),req,self.root/"review")
        origin=returned["citations"][0]["reference"]
        self.assertEqual(digest(self.ai/origin["chunk"]),origin["chunk_sha256"])
        self.assertFalse(returned["claim_validated"])
        tech,_,_=self.share("technical","2")
        self.assertTrue({x["reference_id"] for x in rows}.isdisjoint(x["reference_id"] for x in self.rows(tech)))
        self.assertTrue(any(x["timestamp_utc"] and x["timestamp_utc"].endswith(".000000Z") for x in self.rows(tech)))
    def test_invalid_folders_and_resealed_map(self):
        with self.assertRaises(ValueError):prepare_share(self.ai,digest(self.ai/"SHA256SUMS"),self.root/"nested",self.root/"nested"/"private")
        share,private,r=self.share();share2,private2,r2=self.share("minimal","2")
        rid=self.rows(share)[0]["reference_id"];req=self.root/"req.json";req.write_bytes(encoded({"schema":REQUEST,"citations":[rid]}))
        def resolve(out,private_path=private,private_digest=r["private_sha256"]):
            return resolve_citations(share,r["share_sha256"],private_path,private_digest,self.ai,digest(self.ai/"SHA256SUMS"),req,self.root/out)
        with self.assertRaises(ValueError):resolve("bad",private2,r2["private_sha256"])
        req.write_bytes(encoded({"schema":REQUEST,"citations":[rid,rid]}))
        with self.assertRaises(ValueError):resolve("bad2")
        req.write_bytes(encoded({"schema":REQUEST,"citations":[rid]}))
        p=private/"local-map.jsonl";rows=[json.loads(line) for line in p.read_text().splitlines()]
        next(row for row in rows if row["reference_id"]==rid)["reference"]["artifact_sha256"]="f"*64
        p.write_bytes(b"".join(encoded(row) for row in rows))
        with self.assertRaises(ValueError):resolve("bad3")
        with self.assertRaises(ValueError):resolve("bad4",private,reseal(private))
        self.assertFalse((self.root/"bad4").exists())
        # Even with a new private checksum, swapping to another valid origin
        # cannot reproduce the original GOV ID and projected row hash.
        p=private/"local-map.jsonl";original=[json.loads(line) for line in p.read_text().splitlines()]
        victim=next(x for x in original if x["reference_id"]==rid)
        replacement=next(x for x in original if x["reference_id"]!=rid)
        for k in ("reference","time_basis","timestamp_utc","observation_utc"):victim[k]=replacement[k]
        p.write_bytes(b"".join(encoded(row) for row in original))
        with self.assertRaises(ValueError):resolve("bad5",private,reseal(private))
    def test_mixed_enterprise_share(self):
        from test_multihost_333 import MultiHost333
        test=MultiHost333();test.setUp()
        try:
            bundle=test.mixed();share=self.root/"mixed-share";private=self.root/"mixed-private"
            result=prepare_share(bundle,digest(bundle/"SHA256SUMS"),share,private,"technical")
            summary=json.loads((share/"00_share_context.json").read_text())
            self.assertEqual({a["platform"] for a in summary["acquisitions"]},{"Windows","Linux"})
            rows=self.rows(share)
            self.assertEqual(len({x["host"] for x in rows}),2)
            tokens=[v for r in rows for k,v in r["fields"].items() if k in {"remote_address","source_ip"} and isinstance(v,str)]
            self.assertGreater(len(tokens),len(set(tokens)))
            selected=[next(x for x in rows if x["host"]==host)["reference_id"] for host in sorted({x["host"] for x in rows})]
            req=self.root/"mixed-request.json";req.write_bytes(encoded({"schema":REQUEST,"citations":selected}))
            resolved=resolve_citations(share,result["share_sha256"],private,result["private_sha256"],bundle,digest(bundle/"SHA256SUMS"),req,self.root/"mixed-review")
            self.assertEqual(len({x["reference"]["evidence_sha256"] for x in resolved["citations"]}),2)
        finally:test.doCleanups()
    def test_encrypted_private_key(self):
        key=serialization.load_pem_private_key(self.keys["custodian-a"].read_bytes(),password=None)
        encrypted=self.root/"encrypted.pem";encrypted.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.BestAvailableEncryption(b"synthetic password")))
        result=append_ledger(self.trust,self.trust_sha,encrypted,"custodian-a","register","ai_share",self.subject,self.root/"encrypted-ledger.json",password=b"synthetic password")
        self.assertTrue(verify_ledger(self.root/"encrypted-ledger.json",result["ledger_sha256"],self.trust,self.trust_sha)["valid"])
        with self.assertRaises(ValueError):append_ledger(self.trust,self.trust_sha,encrypted,"custodian-a","register","ai_share",self.subject,self.root/"bad-key.json",password=b"wrong")

    def test_resealed_untrusted_source_field_is_never_copied(self):
        path=next(self.ai.glob("web_*.jsonl"));rows=[json.loads(x) for x in path.read_text().splitlines()]
        rows[1]["fields"]["evil"]="SECRET_NEW_RAW";rows[1]["fields"]["process_name"]="SECRET_PATH"
        path.write_bytes(b"".join(encoded(x) for x in rows))
        catalog=self.ai/"02_artifact_index.json";obj=json.loads(catalog.read_text())
        for info in obj["chunks"]:
            if info["file"]==path.name:info["sha256"]=digest(path)
        catalog.write_bytes(encoded(obj))
        clocks=self.ai/"04_timeline_index.json";obj=json.loads(clocks.read_text())
        for info in obj["chunks"]:
            if info["file"]==path.name:info["sha256"]=digest(path)
        clocks.write_bytes(encoded(obj));reseal(self.ai)
        share,_,_=self.share("technical")
        self.assertNotIn("SECRET_NEW_RAW","".join(p.read_text() for p in share.iterdir()))
        self.assertNotIn("SECRET_PATH","".join(p.read_text() for p in share.iterdir()))

if __name__=="__main__":unittest.main()
