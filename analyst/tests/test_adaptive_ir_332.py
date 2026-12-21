import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from artifacthog_analysis.adaptive_ir import plan, SCENARIOS
from artifacthog_analysis.ai_export import export_evidence
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.evidence_quality import MATRIX
from test_timeline import fixture, fake_verify

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

class AdaptiveIR332(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def exported(self, platform="Linux", extra=None, **kw):
        raw = self.root / "raw"
        fixture(raw, platform, extra)
        target = self.root / "ai"
        with Evidence(raw, "unused", verify_fn=fake_verify) as e:
            export_evidence(e, target, **kw)
        return target

    def reseal(self, src):
        (src / "SHA256SUMS").write_text("".join(f"{sha(p)}  {p.name}\n" for p in sorted(src.iterdir()) if p.name != "SHA256SUMS"), encoding="ascii")
        return sha(src / "SHA256SUMS")

    def test_linux_all_profiles_and_deterministic_outputs(self):
        src = self.exported(extra={"logs/classic/auth.log.tail": b"2026-01-01T10:00:00Z host sshd[51]: Accepted publickey for synthetic from 192.0.2.1 port 1234 ssh2\n",
                                   "network/proc-tcp.txt": b"", "filesystem/tmp.jsonl": b""})
        expected = sha(src / "SHA256SUMS")
        for scenario in SCENARIOS:
            result = plan(src, expected, self.root / scenario, scenario, ("authentication",) if scenario == "custom" else ())
            self.assertFalse(result["execution_authorized"])
            self.assertEqual(result["explicit_opt_ins_preapproved"], [])
            self.assertNotIn("SECRET_UNPARSED_BYTES", json.dumps(result))
            self.assertNotIn("192.0.2.1", json.dumps(result))
            self.assertTrue((self.root / scenario / "PLAN_ES.md").exists())
            self.assertFalse((self.root / scenario / "INCOMPLETE").exists())
        result = plan(src, expected, self.root / "repeat", "cryptomining")
        self.assertEqual((self.root / "repeat" / "adaptive_plan.json").read_bytes(), (self.root / "cryptomining" / "adaptive_plan.json").read_bytes())
        alternate = [a for a in result["actions"] if a["family"] == "authentication"]
        self.assertTrue(alternate)
        self.assertTrue(all(a["priority"] == "review" for a in alternate))
        unparsed = [a for a in result["actions"] if a["disposition"] == "not_parsed"]
        self.assertTrue(unparsed)
        self.assertTrue(all(a["action"] == "decode_existing" and a["references"] for a in unparsed))

    def test_windows_profile_and_scope_limits(self):
        src = self.exported("Windows")
        result = plan(src, sha(src / "SHA256SUMS"), self.root / "out", "container-incident")
        self.assertEqual(result["suggested_collector_profile"], "general")
        self.assertIn("outside", result["scope_notes"][0])
        self.assertFalse(result["execution_authorized"])

    def test_tamper_and_invalid_output(self):
        src = self.exported()
        expected = sha(src / "SHA256SUMS")
        for output in (src / "nested", src):
            with self.assertRaises(ValueError):
                plan(src, expected, output)
        (src / "03_evidence_gaps.json").write_text("{}")
        with self.assertRaises(ValueError):
            plan(src, expected, self.root / "out")
        self.assertFalse((self.root / "out").exists())

    def test_cross_export_and_inconsistent_disposition(self):
        src = self.exported()
        q = src / "03_evidence_gaps.json"
        original = json.loads(q.read_text())
        data = dict(original, export_id="0"*24)
        q.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            plan(src, self.reseal(src), self.root / "out")
        original["families"][0]["sources"][0]["disposition"] = "failed"
        q.write_text(json.dumps(original))
        with self.assertRaises(ValueError):
            plan(src, self.reseal(src), self.root / "out")

    def test_legacy_matrix_and_custom_validation(self):
        src = self.exported()
        q = src / "03_evidence_gaps.json"
        data = json.loads(q.read_text())
        data["families"] = [f for f in data["families"] if f["family"] != "web_logs"]
        q.write_text(json.dumps(data))
        expected = self.reseal(src)
        result = plan(src, expected, self.root / "out", "web-compromise")
        self.assertTrue(any(a["disposition"] == "matrix_not_recorded" for a in result["actions"]))
        for scenario, families in (("general", ("audit",)), ("custom", ()), ("custom", ("defender",)), ("custom", ("audit","audit")), ("invalid", ())):
            with self.assertRaises(ValueError):
                plan(src, expected, self.root / "bad", scenario, families)

    def test_reject_identifier_export(self):
        src = self.exported(identifiers=True)
        with self.assertRaises(ValueError):
            plan(src, sha(src / "SHA256SUMS"), self.root / "out")
