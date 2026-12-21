"""Synthetic public regressions; no enterprise logs or real indicators."""
from pathlib import Path
import tempfile
import json
import unittest
from unittest.mock import patch
from artifacthog_analysis import casework as c
from artifacthog_analysis.detections import analyze
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.linux_events import auth_line, snapshot_line
from artifacthog_analysis.linux_replay import replay
from artifacthog_analysis.timeline import build_timeline
from artifacthog_analysis.export import write_exports
from test_timeline import fixture, fake_verify, digest

IP="192.0.2.10"
LEGACY=f"Jan  5 09:00:00 lab sshd[100]: Failed password for invalid user sample from {IP} port 1234 ssh2"
SUDO="Jan  5 09:01:00 lab sudo[101]: sample : TTY=pts/0 ; PWD=/home/sample ; USER=root ; COMMAND=/tmp/synthetic ARGUMENT_DO_NOT_EXPORT"
MEMFD="lrwxrwxrwx 1 root root 0 Jan 5 09:01 /proc/102/exe -> /memfd:synthetic (deleted)"
NORMAL="Jan  5 09:02:00 lab sudo[103]: sample : PWD=/home/sample ; USER=root ; COMMAND=/usr/bin/true SECRET_DO_NOT_EXPORT"

class EnterpriseLinuxTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
    def make(self,name,extra):
        r=self.root/name
        records=fixture(r,"Linux",extra,architecture="amd64",meta_extra={"ComputerName":name})
        return r,digest(records["manifest.sha256.csv"])
    def evidence(self,path):return Evidence(path,"unused",verify_fn=fake_verify)
    def test_legacy_and_ipv6(self):
        r=auth_line("/var/log/auth.log.2.gz:"+LEGACY)
        self.assertEqual(r["time_basis"],"unresolved_source");self.assertIsNone(r["timestamp"])
        self.assertEqual(r["fields"]["legacy_clock"],"Jan 05 09:00:00")
        v=auth_line("2026-01-05T07:00:00+01:00 lab sshd-session[21]: Accepted publickey for sample from 2001:db8::1 port 50000 ssh2: RSA fingerprint")
        self.assertEqual(v["timestamp"],"2026-01-05T06:00:00.000000Z")
        self.assertEqual(v["fields"]["source_ip"],"2001:db8::1")
        self.assertNotIn("fingerprint",json.dumps(v))
        self.assertIsNone(auth_line(LEGACY.replace("Jan  5","Feb 31")))
        self.assertIsNone(auth_line(LEGACY.replace(IP,"999.999.999.999")))
        self.assertIsNone(auth_line(LEGACY.replace("1234","99999")))
    def test_root_temp_and_memfd_only(self):
        self.assertEqual(auth_line(SUDO)["fields"]["action"],"sudo_root_temp")
        self.assertNotIn("ARGUMENT",json.dumps(auth_line(SUDO)))
        self.assertEqual(auth_line(NORMAL)["fields"]["action"],"sudo_root")
        self.assertIsNone(auth_line(SUDO.replace("USER=root","USER=sample")))
        self.assertIsNone(auth_line(SUDO.replace("USER=root","USER=sample ; USER=root")))
        self.assertEqual(snapshot_line(MEMFD)["fields"]["pid"],102)
        self.assertIsNone(snapshot_line(MEMFD.replace("/exe ->","/fd/3 ->")))
        self.assertIsNone(snapshot_line("random "+MEMFD))
    def test_export_replay_discloses_unverified_and_dedup_alert(self):
        p=self.root/"first.txt";q=self.root/"second.txt"
        p.write_text("\n".join((LEGACY,SUDO,MEMFD,NORMAL,"unrecognized text"))+"\n")
        q.write_text("/var/log/auth.log.1:"+SUDO+"\n")
        result=replay([p,q])
        self.assertFalse(result["verified_acquisition"]);self.assertTrue(result["limited"])
        self.assertEqual(len(result["events"]),5);self.assertEqual(result["counts"]["sudo_root_temp"],2)
        self.assertEqual({f["rule_id"] for f in result["findings"]},{"AH-LNX-006","AH-LNX-007"})
        self.assertEqual(len(result["findings"]),2)
        self.assertNotIn("ARGUMENT_DO_NOT_EXPORT",json.dumps(result))
        self.assertNotIn("first.txt",json.dumps(result))
        self.assertTrue(all(len(e["source"]["sha256"])==64 for e in result["events"]))
        self.assertTrue(all(e["timestamp"] is None for e in result["events"]))
        with self.assertRaises(ValueError):replay([p,p])
    def test_verified_timeline_and_candidate_rules(self):
        auth="\n".join([LEGACY]*10+[SUDO,NORMAL])
        root,_=self.make("linux",{"logs/classic/auth.log.tail":auth.encode(),
                    "system/processes.jsonl":b'{"pid":102,"name":"sample","executable":"/memfd:sample (deleted)"}\n'})
        with self.evidence(root) as e:
            t=build_timeline(e);d=analyze(e,t)
        self.assertTrue(t["analysis_limited"])
        self.assertEqual(sum(x["time_basis"]=="unresolved_source" for x in t["events"]),12)
        self.assertEqual({x["rule_id"] for x in d["findings"]},{"AH-LNX-006","AH-LNX-007"})
        self.assertFalse(any(x["rule_id"]=="AH-LNX-005" for x in d["findings"]))
        out=self.root/"exports";write_exports(t,out,root)
        self.assertEqual(json.loads((out/"coverage.json").read_text())["unresolved_source_records_omitted_from_timestamp_exports"],12)
        self.assertNotIn("unresolved_source",(out/"timesketch.csv").read_text())
    def test_resolved_bursts_and_overlap(self):
        lines=[f"2026-01-05T09:00:0{i}Z lab sshd[{100+i}]: Failed password for sample from {IP} port {1234+i} ssh2" for i in range(5)]
        changes=[f"2026-01-05T09:01:0{i}Z lab chpasswd[{200+i}]: pam_unix(chpasswd:chauthtok): password changed for sample{i}" for i in range(3)]
        root,_=self.make("linux",{"logs/classic/auth.log.tail":("\n".join(lines+changes)).encode(),
                "logs/journal.txt":("\n".join(lines+changes)).encode()})
        with self.evidence(root) as e:
            t=build_timeline(e);d=analyze(e,t)
        self.assertEqual([x["rule_id"] for x in d["findings"]],["AH-LNX-005","AH-LNX-008"])
        self.assertEqual(len(d["findings"][0]["references"]),5)
        self.assertEqual(len(d["findings"][1]["references"]),3)
        root,_=self.make("duplicate",{"logs/classic/auth.log.tail":("\n".join([lines[0]]*10)).encode()})
        with self.evidence(root) as e:self.assertFalse(analyze(e,build_timeline(e))["findings"])
    def test_unresolved_not_used_for_cross_host_time_or_time_filter(self):
        db=self.root/"case.sqlite";c.init_case(db,"SYNTHETIC")
        for host in ("a","b"):
            src,sha=self.make(host,{"logs/classic/auth.log.tail":LEGACY.encode()})
            c.ingest(db,host,src,"unused",sha,factory=lambda *a:Evidence(*a,verify_fn=fake_verify))
        with c.database(db) as h:
            c.add_ioc(h,"ip:"+IP,"approved test")
            result=c.correlate(h,include_private=True)
            self.assertEqual(len(result["ioc_matches"]),2)
            self.assertFalse(result["links"])
            self.assertFalse(any(e["time_basis"]=="unresolved_source" for e in c.search_events(h,start="2026-01-01T00:00:00Z")["events"]))
    def test_volatile_data_prioritized(self):
        root,_=self.make("linux",{"logs/classic/auth.log.tail":(LEGACY+"\n").encode()*20,
                    "network/proc-tcp.txt":b"sl local_address rem_address st\n0: 0100007F:01BB 010200C0:0050 01\n"})
        with self.evidence(root) as e,patch("artifacthog_analysis.timeline.MAX_EVENTS",3):
            t=build_timeline(e)
        self.assertTrue(t["analysis_limited"])
        self.assertTrue(any(x["type"]=="network_connection" for x in t["events"]))

    def test_expired_hosts_do_not_exhaust_pair_budget(self):
        db=self.root/"perf.sqlite";c.init_case(db,"SYNTHETIC")
        for i in range(5):
            stamp=f"2026-01-05T0{i}:00:00Z"
            line=f"{stamp} lab sshd[100]: Accepted password for sample from {IP} port 1234 ssh2"
            src,sha=self.make(f"host{i}",{"logs/classic/auth.log.tail":line.encode()})
            c.ingest(db,f"host{i}",src,"unused",sha,factory=lambda *a:Evidence(*a,verify_fn=fake_verify))
        # Add a new host within the last event's window. Expired hosts must not
        # exhaust the only candidate-pair check before this legitimate match.
        src,sha=self.make("near",{"logs/classic/auth.log.tail":f"2026-01-05T04:00:10Z lab sshd[100]: Accepted password for sample from {IP} port 1234 ssh2".encode()})
        c.ingest(db,"near",src,"unused",sha,factory=lambda *a:Evidence(*a,verify_fn=fake_verify))
        with c.database(db,readonly=True) as h,patch.object(c,"MAX_PAIR_CHECKS",1):
            result=c.correlate(h,window=60,include_private=True)
        self.assertEqual(len(result["links"]),1)
        self.assertEqual({x["host_id"] for x in result["links"][0]["references"]},{"host4","near"})

    def test_external_replay_budget_is_explicit(self):
        p=self.root/"fixture.txt";p.write_text((LEGACY+"\n")*5+"x"*20000+"\n")
        with patch("artifacthog_analysis.linux_replay.MAX_EVENTS",2):
            result=replay([p])
        self.assertTrue(result["budget_limited"])
        self.assertEqual(len(result["events"]),2)
        self.assertEqual(result["sources"][0]["event_cap_omissions"],3)
        self.assertEqual(result["sources"][0]["oversized"],1)
