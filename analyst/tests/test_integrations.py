import json
import os
import tempfile
import unittest
import urllib.parse
import urllib.error
from pathlib import Path
from unittest.mock import patch,Mock
from artifacthog_analysis import integrations as i
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.timeline import build_timeline
from test_timeline import fixture,fake_verify

DIGEST="a"*64
INSTANCE="12345678-1234-1234-1234-123456789abc"
class IntegrationTests(unittest.TestCase):
    def test_explicit_indicator_validation(self):
        for value in ("ip:127.0.0.1","ip:10.1.2.3","ip:::ffff:10.1.2.3","ip:224.1.1.1","ip:192.0.2.2",
                      "domain:host.local","domain:api.example.com/path","sha256:abc","url:https://example.com"):
            with self.subTest(value=value),self.assertRaises(ValueError):i.approved([value],"gti")
        self.assertEqual(i.approved(["ip:10.1.2.3","ip:10.1.2.3"],"secops",True),[("ip","10.1.2.3")])
        with self.assertRaises(ValueError):i.approved(["ip:10.1.2.3"],"gti",True)
        with self.assertRaises(ValueError):i.approved(["domain:example.com"],"secops")
        with self.assertRaises(ValueError):i.approved(["ip:8.8.8.8"]*11,"gti")
    def test_gti_minimized_and_curated_context(self):
        calls=[]
        def transport(url,headers,body=None):
            calls.append((url,headers,body))
            if "associations" in url:
                return {"data":[{"id":"collection-1","attributes":{"origin":"Google Threat Intelligence","collection_type":"campaign","name":"Synthetic campaign","description":"DO NOT RETAIN"}},{"id":"collection-2","attributes":{"origin":"Crowdsourced","name":"Synthetic community"}}],"links":{"next":"https://untrusted.invalid/next"}},DIGEST
            return {"data":{"id":"8.8.8.8","attributes":{"last_analysis_stats":{"malicious":2,"suspicious":1},"gti_assessment":{"verdict":{"value":"VERDICT_SUSPICIOUS"},"severity":{"value":"SEVERITY_LOW"},"threat_score":{"value":20}},"whois":"PRIVATE RAW DATA"}}},DIGEST
        result,limited=i.gti_lookup([("ip","8.8.8.8")],"synthetic",transport,True)
        self.assertTrue(limited);self.assertEqual(len(calls),2)
        self.assertEqual(calls[0][0],"https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8")
        self.assertEqual(calls[0][1]["x-tool"],"ArtifactHog")
        self.assertIsNone(calls[0][2]);self.assertEqual(result[0]["gti_assessment"]["threat_score"],20)
        self.assertTrue(result[0]["associations"]["objects"][0]["gti_curated"])
        self.assertFalse(result[0]["associations"]["objects"][1]["gti_curated"])
        self.assertNotIn("PRIVATE RAW DATA",json.dumps(result));self.assertNotIn("DO NOT RETAIN",json.dumps(result))
    def test_gti_rate_limit_and_mismatch(self):
        def rate(*_):raise i.RemoteFailure(429,"rate_limited")
        transport=Mock(side_effect=rate)
        rows,limited=i.gti_lookup([("ip","8.8.8.8"),("ip","1.1.1.1")],"key",transport)
        self.assertTrue(limited);self.assertEqual(transport.call_count,1);self.assertEqual(rows[1]["status"],"not_attempted")
        rows,limited=i.gti_lookup([("ip","8.8.8.8")],"key",lambda *_:({"data":{"id":"1.1.1.1","attributes":{}}},DIGEST))
        self.assertTrue(limited);self.assertEqual(rows[0]["status"],"indicator_mismatch")
    def test_misp_read_only_exact_match(self):
        calls=[]
        def transport(url,headers,body):
            calls.append((url,headers,body))
            typ=body["type"]
            return {"response":{"Attribute":[{"type":typ,"value":"8.8.8.8","id":"4","event_id":"9","to_ids":True,"comment":"RAW"},
                {"type":typ,"value":"1.1.1.1","id":"5"},{"type":typ,"value":"8.8.8.8","id":"6","deleted":True}]}},DIGEST
        rows,limited=i.misp_lookup([("ip","8.8.8.8")],"https://misp.example.com/misp","key",transport)
        self.assertFalse(limited);self.assertEqual(len(calls),2)
        self.assertEqual(calls[0][0],"https://misp.example.com/misp/attributes/restSearch")
        self.assertEqual(calls[0][1]["Authorization"],"key")
        self.assertEqual(calls[0][2]["limit"],100)
        self.assertEqual([x["matches"][0]["attribute_id"] for x in rows],["4","4"])
        self.assertNotIn("RAW",json.dumps(rows))
        for bad in ("http://misp.example.com","https://user:pw@misp.example.com","https://misp.example.com/?q=1","https://misp.example.com/../test"):
            with self.assertRaises(ValueError):i.misp_endpoint(bad)
    def test_secops_direction_and_bounds(self):
        calls=[]
        def transport(url,headers):
            calls.append((url,headers))
            return {"events":[{"udm":{"metadata":{"eventTimestamp":"2026-01-01T10:00:00Z","id":"synthetic","eventType":"NETWORK_CONNECTION","productName":"test","description":"SECRET"},
                "principal":{"ip":["10.1.2.3","192.0.2.123"],"hostname":"SECRET_HOST"},"target":{"ip":["8.8.8.8"]}}},
                {"udm":{"metadata":{"eventTimestamp":"2026-01-01T10:00:00Z"},"principal":{"ip":["1.1.1.1"]}}}],"moreDataAvailable":True},DIGEST
        result,limited=i.secops_lookup([("ip","10.1.2.3"),("ip","8.8.8.8")],"test-project","eu",INSTANCE,
            "2026-01-01T00:00:00Z","2026-01-02T00:00:00Z",200,"token",transport)
        self.assertTrue(limited);self.assertEqual(result["omitted"],1);self.assertEqual(len(result["events"]),1)
        self.assertEqual(result["events"][0]["matched_indicators"],[{"role":"principal","ip":"10.1.2.3"},{"role":"target","ip":"8.8.8.8"}])
        self.assertNotIn("SECRET",json.dumps(result));self.assertNotIn("192.0.2.123",json.dumps(result))
        url,headers=calls[0];parsed=urllib.parse.urlsplit(url);qs=urllib.parse.parse_qs(parsed.query)
        self.assertEqual(parsed.hostname,"eu-chronicle.googleapis.com")
        self.assertTrue(parsed.path.endswith(":udmSearch"));self.assertEqual(headers["Authorization"],"Bearer token")
        self.assertIn('principal.ip = "10.1.2.3"',qs["query"][0])
        self.assertEqual(qs["timeRange.startTime"],["2026-01-01T00:00:00.000000Z"])
        with self.assertRaises(ValueError):i.time_range("2026-01-01T00:00:00Z","2026-02-01T00:00:00Z")
        with self.assertRaises(ValueError):i.secops_endpoint("test-project","attacker.invalid",INSTANCE)
    def test_consent_before_transport_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"report.json"
            base=["gti","--indicator","ip:8.8.8.8","--output",str(path)]
            with patch.dict(os.environ,{"ARTIFACTHOG_GTI_API_KEY":"fake"}),patch.object(i,"gti_lookup") as remote:
                self.assertEqual(i.main(base),1)
                self.assertEqual(i.main(base+["--allow-network","--approve-indicators"]),1)
                remote.assert_not_called();self.assertFalse(path.exists())
                path.write_text("unchanged")
                self.assertEqual(i.main(base+["--allow-network","--approve-indicators","--acknowledge-shared-dataset"]),1)
                remote.assert_not_called();self.assertEqual(path.read_text(),"unchanged")
    def test_local_plan_verified_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"case";fixture(path,extra={"System Information/Active Connections.csv":
                b"OwningProcess,CreationTime,LocalAddress,RemoteAddress,LocalPort,RemotePort,State\n11,2026-01-01T10:01:00Z,10.1.2.3,8.8.8.8,1234,443,Established\n"})
            with Evidence(path,"unused",verify_fn=fake_verify) as e:
                plan=i.case_candidates(build_timeline(e))
            self.assertEqual([x["indicator"] for x in plan["candidates"]],["8.8.8.8"])
            self.assertEqual(plan["candidates"][0]["references"][0]["observed_field"],"remote_address")
    def test_transport_refuses_redirect_and_bad_json(self):
        request=urllib.request.Request("https://example.com")
        self.assertIsNone(i.NoRedirect().redirect_request(request,None,302,"",{},"https://other.invalid"))
        class Response:
            status=200;headers={}
            def __init__(self,data):self.data=data
            def __enter__(self):return self
            def __exit__(self,*_):pass
            def read1(self,n):result=self.data[:n];self.data=self.data[n:];return result
        with patch.object(i.urllib.request,"build_opener") as build:
            build.return_value.open.return_value=Response(b'{"x":1,"x":2}')
            with self.assertRaises(i.RemoteFailure):i.request_json("https://example.com",{})
            build.return_value.open.return_value=Response(b'{"x":1}')
            self.assertEqual(i.request_json("https://example.com",{})[0],{"x":1})
            self.assertEqual(build.call_args.args[0].proxies,{})
            with self.assertRaises(ValueError):i.request_json("http://example.com",{})
