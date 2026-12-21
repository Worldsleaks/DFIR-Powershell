"""Regression cases for loss of forensic coverage and ambiguous results."""
import http.client
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from artifacthog_analysis import advanced, integrations, report, timeline
from artifacthog_analysis.evidence import Evidence, EvidenceIntegrityError, open_regular
from artifacthog_analysis.sigma import compile_rule, evaluate
from test_timeline import fixture, fake_verify, digest
from test_sigma_extended import event, rule

class HotfixTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)

    def test_bad_windows_rows_and_platform_boundary(self):
        root=self.root/"case"
        fixture(root,extra={
            "System Information/Processes.csv":b"ProcessId,Name\n10,safe\ninvalid,bad\n11\n12,ok\n",
            "System Information/Active Connections.csv":b"OwningProcess,LocalAddress,RemoteAddress,LocalPort,RemotePort\n10,10.0.0.1,8.8.8.8,12345,65536\n10,10.0.0.1,invalid,12345,443\n10,10.0.0.1,8.8.8.8,12345,443\n",
            "system/processes.jsonl":b'{"pid":999}\n'})
        with Evidence(root,"unused",verify_fn=fake_verify) as e:
            t=timeline.build_timeline(e)
        self.assertTrue(t["analysis_limited"])
        self.assertEqual(len(t["events"]),3)
        self.assertEqual(t["coverage"]["system/processes.jsonl"]["status"],"not_parsed")
        self.assertEqual(t["coverage"]["System Information/Active Connections.csv"]["status"],"limited")

    def test_duplicate_header_reports_limit(self):
        root=self.root/"case"
        fixture(root,extra={"System Information/Processes.csv":b"ProcessId,ProcessId\n10,20\n"})
        with Evidence(root,"unused",verify_fn=fake_verify) as e:
            t=timeline.build_timeline(e)
        self.assertTrue(t["analysis_limited"])
        self.assertEqual(t["coverage"]["System Information/Processes.csv"]["events"],0)

    def test_linux_invalid_numbers_and_duplicate_keys(self):
        root=self.root/"case"
        fixture(root,"Linux",extra={"system/processes.jsonl":
            b'{"pid":true}\n{"pid":12.5}\n{"pid":1,"pid":2}\n{"pid":"42"}\n'})
        with Evidence(root,"unused",verify_fn=fake_verify) as e:
            t=timeline.build_timeline(e)
        self.assertEqual([x["fields"]["pid"] for x in t["events"] if x["type"]=="process"],[42])
        self.assertTrue(t["analysis_limited"])
        self.assertIsNone(timeline.addr(1))

    def test_collection_partial_propagates_to_cli(self):
        root=self.root/"case"
        fixture(root,meta_extra={"Status":"Partial"})
        def factory(*args):
            return Evidence(*args,verify_fn=fake_verify)
        with patch.object(timeline,"Evidence",factory),patch.object(report,"Evidence",factory),patch.object(advanced,"Evidence",factory):
            self.assertEqual(timeline.main([str(root),"--verifier","unused","--output",str(self.root/"timeline.json")]),2)
            self.assertEqual(report.main([str(root),"--verifier","unused","--output",str(self.root/"report")]),2)
            self.assertEqual(advanced.main(["export",str(root),"--verifier","unused","--output",str(self.root/"export")]),2)
        result=json.loads((self.root/"timeline.json").read_text())
        self.assertTrue(result["collection_limited"])
        self.assertFalse(result["analysis_limited"])

    def test_missing_fields_do_not_satisfy_negative_filters(self):
        r=rule({"sel":{"RemotePort":443},"filter":{"LocalPort":80},"condition":"sel and not filter"})
        pred=compile_rule(r)
        self.assertIsNone(pred(event(remote_port=443),"Windows"))
        self.assertTrue(pred(event(remote_port=443,local_port=81),"Windows"))
        self.assertFalse(pred(event(remote_port=443,local_port=80),"Windows"))
        path=self.root/"rule.yml";path.write_text(json.dumps(r))
        t={"events":[event(remote_port=443),event(remote_port=443,local_port=81)],"platform":"Windows","analysis_limited":False,"evidence_sha256":"a"*64}
        result=evaluate(t,[path])
        self.assertEqual(len(result["matches"]),1)
        self.assertEqual(result["rules"][0]["evaluation"]["unknown_events"],1)
        self.assertTrue(result["limited"])

    @unittest.skipUnless(hasattr(os,"mkfifo"),"POSIX FIFO test")
    def test_nonregular_input_never_blocks(self):
        path=self.root/"fifo"
        os.mkfifo(path)
        with self.assertRaises((ValueError,OSError)):open_regular(path)

    @unittest.skipUnless(os.open in os.supports_dir_fd and hasattr(os,"O_NOFOLLOW"),"descriptor-relative POSIX test")
    def test_member_replaced_by_symlink(self):
        root=self.root/"case";fixture(root)
        path=root/"System Information/Processes.csv"
        outside=self.root/"outside";outside.write_bytes(path.read_bytes())
        with Evidence(root,"unused",verify_fn=fake_verify) as e:
            path.unlink();path.symlink_to(outside)
            with self.assertRaises(EvidenceIntegrityError):e.read("System Information/Processes.csv")

    def test_api_unexpected_success_response(self):
        args=([("ip","8.8.8.8")],"test-project","eu","12345678-1234-1234-1234-123456789abc","2026-01-01T00:00:00Z","2026-01-02T00:00:00Z",200,"synthetic")
        for obj in ({"error":{"code":403}},{"stats":{"results":[]}},{"unexpected":[]},{"events":None}):
            with self.subTest(obj=obj):
                result,limited=integrations.secops_lookup(*args,transport=lambda *_:(obj,"a"*64))
                self.assertTrue(limited)
                self.assertEqual(result["status"],"invalid_schema")
        result,limited=integrations.secops_lookup(*args,transport=lambda *_:({},"a"*64))
        self.assertFalse(limited)
        self.assertEqual(result["status"],"complete")
        rows,limited=integrations.gti_lookup([("ip","8.8.8.8")],"synthetic",lambda *_:({"data":{"id":"8.8.8.8","attributes":{}}},"a"*64))
        self.assertTrue(limited);self.assertEqual(rows[0]["status"],"reputation_unavailable")

    def test_incomplete_transport_is_sanitized(self):
        with patch.object(integrations.urllib.request,"build_opener") as build:
            build.return_value.open.side_effect=http.client.IncompleteRead(b"secret")
            with self.assertRaises(integrations.RemoteFailure) as caught:integrations.request_json("https://example.com",{})
        self.assertEqual(caught.exception.reason,"transport_failed")
        self.assertNotIn("secret",str(caught.exception))
