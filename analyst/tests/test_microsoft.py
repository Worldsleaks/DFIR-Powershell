"""Synthetic Microsoft API contract and consent tests (no network access)."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from artifacthog_analysis import integrations as i, microsoft as m

START = "2026-01-01T10:00:00Z"
END = "2026-01-01T11:00:00Z"
WS = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
IP = "8.8.8.8"
HASH = "a" * 64
DIGEST = "b" * 64

def columns(*names):
    return [{"name": n, "type": "datetime" if n in ("TimeGenerated", "Timestamp") else "string"} for n in names]

class MicrosoftTests(unittest.TestCase):
    def result(self, provider, table, items, obj, limit=20, private=False):
        with patch("builtins.print"):
            return m.lookup(provider, table, items, START, END, limit, "SECRET",
                            workspace=WS if provider=="sentinel" else None,
                            allow_private=private, transport=lambda *a:(obj,DIGEST))

    def test_sentinel_exact_roles_and_redaction(self):
        obj={"tables":[{"name":"PrimaryResult","columns":columns("TimeGenerated","SourceIP","DestinationIP"),
                        "rows":[[START,IP,"10.0.0.1"],[END,IP,IP],[START,"1.1.1.1","2.2.2.2"]]}]}
        r, limited=self.result("sentinel","CommonSecurityLog",[("ip",IP)],obj)
        self.assertTrue(limited)
        self.assertEqual(len(r["events"]),1)
        self.assertEqual(r["events"][0]["matched_indicators"],[{"kind":"ip","indicator":IP,"field":"SourceIP"}])
        self.assertEqual(r["omitted"],2)
        self.assertEqual(r["response_sha256"],DIGEST)
        self.assertNotIn("10.0.0.1",json.dumps(r))
        self.assertNotIn("SECRET",json.dumps(r))

    def test_defender_sha256_case_and_request(self):
        def fake(url,headers,body):
            self.assertEqual(url,"https://graph.microsoft.com/v1.0/security/runHuntingQuery")
            self.assertEqual(headers,{"Authorization":"Bearer SECRET"})
            self.assertIn("DeviceFileEvents | where Timestamp",body["query"])
            self.assertNotIn("SECRET",body["query"])
            return {"schema":columns("Timestamp","SHA256"),
                    "results":[{"Timestamp":START,"SHA256":HASH.upper(),"Raw":"DO_NOT_EXPORT"}]},DIGEST
        r, limited=m.lookup("defender","DeviceFileEvents",[("sha256",HASH)],START,END,20,"SECRET",transport=fake)
        self.assertFalse(limited)
        self.assertEqual(r["events"][0]["matched_indicators"][0]["indicator"],HASH)
        self.assertNotIn("DO_NOT_EXPORT",json.dumps(r))

    def test_strict_bounds_and_inputs(self):
        for items,start,end,limit in [
            ([("ip",'8.8.8.8") | take 1')],START,END,20),
            ([("domain","a.com")],START,END,20),
            ([("ip","10.0.0.5")],START,END,20),
            ([("ip",IP)],START,"2026-02-01T00:00:00Z",20),
            ([("ip",IP)],START,END,501)]:
            with self.assertRaises(ValueError):
                m.prepare("sentinel","CommonSecurityLog",items,start,end,limit)
        with self.assertRaises(ValueError):m.endpoint("sentinel","bad/path")
        with self.assertRaises(ValueError):m.prepare("sentinel","custom",[( "ip",IP)],START,END,20)

    def test_empty_partial_malformed_and_failure(self):
        base={"schema":columns("Timestamp","LocalIP","RemoteIP"),"results":[]}
        r,limited=self.result("defender","DeviceNetworkEvents",[("ip",IP)],base)
        self.assertFalse(limited);self.assertEqual(r["status"],"complete")
        for obj in ({}, {"schema":[],"results":[]}, {**base,"@odata.nextLink":"https://untrusted.invalid/"},
                    {**base,"results":[{"Timestamp":START,"RemoteIP":IP}]},
                    {**base,"error":{"code":"PartialError"}}):
            _,limited=self.result("defender","DeviceNetworkEvents",[("ip",IP)],obj,limit=1)
            self.assertTrue(limited)
        def fail(*a):raise i.RemoteFailure(429,"rate_limited")
        r,limited=m.lookup("defender","DeviceNetworkEvents",[("ip",IP)],START,END,20,"SECRET",transport=fail)
        self.assertTrue(limited);self.assertEqual(r["status"],"rate_limited")

    def test_explicit_consent_and_no_token_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"microsoft.json"
            args=["sentinel","--workspace",WS,"--start",START,"--end",END,"--indicator","ip:"+IP,"--output",str(out)]
            with patch.dict(os.environ,{"ARTIFACTHOG_SENTINEL_TOKEN":"SECRET"}),patch.object(m,"lookup",return_value=({"status":"complete"},False)) as lookup:
                self.assertEqual(i.main(args),1);lookup.assert_not_called();self.assertFalse(out.exists())
                self.assertEqual(i.main(args+["--allow-network","--approve-indicators"]),0)
                lookup.assert_called_once();self.assertNotIn("SECRET",out.read_text())
                self.assertEqual(i.main(args+["--allow-network","--approve-indicators"]),1)
