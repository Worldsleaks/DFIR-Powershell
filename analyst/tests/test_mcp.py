import asyncio
from importlib.metadata import version, PackageNotFoundError
import sys
import shutil
import json
import os
import tempfile
import unittest
from pathlib import Path
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.mcp_server import CaseCatalog, build_server, main
from test_timeline import fixture, fake_verify

def sdk_v2():
    try:
        return version("mcp").split(".")[0] == "2"
    except PackageNotFoundError:
        return False

class CatalogTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        fixture(self.root/"sensitive-case-name")
        self.catalog=CaseCatalog(self.root,"unused",evidence_factory=lambda *a:Evidence(*a,verify_fn=fake_verify))
        self.cid=self.catalog.list_cases()["cases"][0]["case_id"]
    def test_scope_and_redaction(self):
        self.assertNotIn("sensitive-case-name",json.dumps(self.catalog.list_cases()))
        self.assertTrue(self.catalog.verify_case(self.cid)["verified"])
        self.assertEqual(self.catalog.get_acquisition_summary(self.cid)["outcomes"],{"Collected":2})
        coverage=self.catalog.get_collection_coverage(self.cid,limit=1)
        self.assertEqual(coverage["next_offset"],1)
        self.assertEqual(len(coverage["rows"][0]["sha256"]),64)
        self.assertNotIn("sensitive-case-name",json.dumps(coverage))
        self.assertIn("findings",self.catalog.get_findings(self.cid))
        with self.assertRaises(ValueError):self.catalog.get_findings(self.cid,limit=101)
        result=self.catalog.search_timeline(self.cid,limit=1)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["next_offset"],1)
        second=self.catalog.search_timeline(self.cid,limit=1,offset=1)
        self.assertNotEqual(second["events"][0]["id"],result["events"][0]["id"])
        all_events=self.catalog.search_timeline(self.cid)["events"]
        network=next(x for x in all_events if x["type"]=="network_connection")
        self.assertNotIn("192.0.2.2",json.dumps(all_events))
        self.assertNotIn("name",network["fields"])
        self.assertEqual(self.catalog.get_evidence_reference(self.cid,network["id"])["event"],network)
        for bad in ("../case","/etc/passwd","0"*24):
            with self.assertRaises(ValueError):self.catalog.verify_case(bad)
        with self.assertRaises(ValueError):self.catalog.search_timeline(self.cid,limit=101)
        with self.assertRaises(ValueError):self.catalog.search_timeline(self.cid,start_utc="2026-01-01")
        with self.assertRaises(ValueError):self.catalog.get_evidence_reference(self.cid,"../x")
    def test_explicit_consent(self):
        with self.assertRaises(SystemExit) as exc:
            main(["--case-root",str(self.root),"--verifier","unused"])
        self.assertEqual(exc.exception.code,2)
    @unittest.skipUnless(sdk_v2() or os.environ.get("ARTIFACTHOG_MCP_REQUIRED"),"MCP SDK 2.x not installed")
    def test_protocol(self):
        from mcp import Client
        async def run():
            async with Client(build_server(self.catalog)) as client:
                tools=(await client.list_tools()).tools
                self.assertEqual({t.name for t in tools},{"list_cases","verify_case","get_acquisition_summary","search_timeline","get_evidence_reference","get_collection_coverage","get_findings"})
                self.assertTrue(all(t.annotations.read_only_hint for t in tools))
                response=await client.call_tool("search_timeline",{"case_id":self.cid,"limit":1})
                self.assertFalse(response.is_error)
                self.assertNotIn("sensitive-case-name",str(response))
        asyncio.run(run())

    @unittest.skipUnless(os.environ.get("ARTIFACTHOG_VERIFY") and (sdk_v2() or os.environ.get("ARTIFACTHOG_MCP_REQUIRED")), "MCP SDK 2.x and compiled verifier required")
    def test_stdio(self):
        from mcp import Client, StdioServerParameters
        params=StdioServerParameters(command=sys.executable,args=["-m","artifacthog_analysis.mcp_server",
            "--case-root",str(self.root),"--verifier",os.environ["ARTIFACTHOG_VERIFY"],"--allow-model-access"])
        async def run():
            async with Client(params) as client:
                self.assertEqual(len((await client.list_tools()).tools),7)
                response=await client.call_tool("verify_case",{"case_id":self.cid})
                self.assertFalse(response.is_error)
                self.assertIn("verified",str(response))
                result=await client.call_tool("search_timeline",{"case_id":self.cid,"limit":1})
                self.assertFalse(result.is_error)
                self.assertNotIn("sensitive-case-name",str(result))
        asyncio.run(run())

    def test_replacement_refused(self):
        self.catalog.verify_case(self.cid)
        root=self.root/"sensitive-case-name"
        moved=self.root/"previous-copy"
        root.rename(moved)
        fixture(root,extra={"new.txt":b"new synthetic acquisition"})
        with self.assertRaises(ValueError):self.catalog.verify_case(self.cid)
