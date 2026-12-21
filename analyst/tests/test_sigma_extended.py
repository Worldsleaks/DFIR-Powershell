import json
import tempfile
import unittest
from pathlib import Path
from artifacthog_analysis.sigma import compile_rule,evaluate,wildcard
from artifacthog_analysis.evtx import parse_xml
from test_advanced import XML

def rule(detection,category="network_connection"):
    return {"title":"Synthetic Sigma","logsource":{"product":"windows","category":category},"detection":detection}

def event(**fields):
    return {"id":"e000001","type":"network_connection","fields":fields,"source":{"artifact":"synthetic","record":1,"sha256":"a"*64}}

class SigmaExtended(unittest.TestCase):
    def test_quantifiers_lists_and_excluded_private_selections(self):
        r=rule({"selection_1":{"RemoteAddress|cidr":"8.8.8.0/24"},"selection_2":{"RemotePort|gte":400},
            "_excluded":{"RemotePort":1},"filter_1":{"RemotePort":22},"condition":"all of selection_* and not 1 of filter_*"})
        test=compile_rule(r)
        self.assertTrue(test(event(remote_address="8.8.8.8",remote_port=443),"Windows"))
        self.assertFalse(test(event(remote_address="8.8.8.8",remote_port=22),"Windows"))
        r["detection"]["condition"]=["all of selection_*","_excluded"]
        self.assertTrue(compile_rule(r)(event(remote_port=1),"Windows"))
        r["detection"]={"selection":{"RemotePort":443},"_excluded":{"RemotePort":1},"condition":"all of them"}
        self.assertTrue(compile_rule(r)(event(remote_port=443),"Windows"))
        r["detection"]["condition"]="1 of missing_*"
        with self.assertRaises(ValueError):compile_rule(r)
    def test_direction_preserved_and_ref(self):
        pred=compile_rule(rule({"sel":{"DestinationIp":"8.8.8.8"},"condition":"sel"}))
        self.assertFalse(pred(event(remote_address="8.8.8.8"),"Windows"))
        self.assertTrue(pred(event(destination_ip="8.8.8.8"),"Windows"))
        pred=compile_rule(rule({"sel":{"RemoteAddress|fieldref":"LocalAddress"},"condition":"sel"}))
        self.assertTrue(pred(event(remote_address="8.8.8.8",local_address="8.8.8.8"),"Windows"))
        self.assertFalse(pred(event(remote_address="8.8.8.8"),"Windows"))
        rec=parse_xml(XML.replace('<Data Name="CommandLine">SECRET</Data>','<Data Name="SourceIp">10.1.2.3</Data><Data Name="DestinationIp">8.8.8.8</Data>'))
        self.assertEqual(rec["fields"]["source_ip"],"10.1.2.3");self.assertEqual(rec["fields"]["destination_ip"],"8.8.8.8")
    def test_wildcards_case_and_escape(self):
        self.assertTrue(wildcard(r"test\*", "contains",False)("prefix TEST* suffix"))
        self.assertFalse(wildcard(r"test\*", "contains",False)("test123"))
        self.assertTrue(wildcard("foo*bar","contains",False)("prefix fooXYZbar suffix"))
        self.assertFalse(wildcard("Test","exact",True)("test"))
        self.assertTrue(wildcard("[abc]","exact",False)("[ABC]"))
    def test_attack_provenance(self):
        r=rule({"sel":{"RemotePort":443},"condition":"sel"})
        r.update({"id":"12345678-1234-1234-1234-123456789abc","level":"medium","tags":["attack.command_and_control","attack.t1071.001","attack.t1071.001","attack.not_a_tactic","custom"]})
        timeline={"events":[event(remote_port=443)],"platform":"Windows","analysis_limited":False,"evidence_sha256":"a"*64}
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"rule.yml";path.write_text(json.dumps(r))
            result=evaluate(timeline,[path])
        hit=result["matches"][0]
        self.assertEqual(hit["attack_techniques"],["T1071.001"])
        self.assertEqual(result["attack_summary"]["technique_match_counts"],{"T1071.001":1})
        self.assertEqual(hit["attack_tactics"],["command_and_control"]);self.assertEqual(len(hit["rule_sha256"]),64)
        self.assertEqual(hit["rule_id"],r["id"])
    def test_no_sigma_regex_or_unknown_field(self):
        for key in ("RemoteAddress|re","CommandLine","RemoteAddress|exists"):
            with self.assertRaises(ValueError):compile_rule(rule({"sel":{key:"test"},"condition":"sel"}))
