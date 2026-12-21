import gzip
import json
import tempfile
import unittest
from pathlib import Path
from artifacthog_analysis.evidence import Evidence
from artifacthog_analysis.timeline import build_timeline
from test_timeline import fixture, fake_verify

class Expansion(unittest.TestCase):
    def test_journal_rotation_cpu_audit(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"case"
            journal={"__REALTIME_TIMESTAMP":"1767261600000000","_BOOT_ID":"a"*32,"_PID":"51","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for test from 192.0.2.45 port 1234 ssh2"}
            fixture(root,"Linux",{
                "logs/journal.jsonl":(json.dumps(journal)+"\n").encode(),
                "logs/rotated/secure.1.gz":gzip.compress(b"2026-01-01T10:01:00Z host sshd[51]: Failed password for test from 192.0.2.45 port 1234 ssh2\n"),
                "logs/classic/audit_audit.log.tail":b"type=SYSCALL msg=audit(1767261600.123:42): synthetic\n",
                "system/process-cpu.jsonl":b'{"pid":"51","start_ticks_since_boot":"100","user_ticks_delta":"15","system_ticks_delta":"2","sample_elapsed_ms":1000,"observed_utc":"2026-01-01T10:00:00Z"}\n'})
            with Evidence(root,"unused",verify_fn=fake_verify) as e:t=build_timeline(e)
            fields=[x["fields"] for x in t["events"]]
            self.assertTrue(any(x.get("action")=="ssh_success" and x.get("boot_id")=="a"*32 for x in fields))
            self.assertTrue(any(x.get("action")=="ssh_failure" for x in fields))
            self.assertTrue(any(x.get("audit_serial")=="42" for x in fields))
            self.assertTrue(any(x.get("user_ticks_delta")=="15" for x in fields))
    def test_udp(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"case"
            fixture(root,extra={"System Information/UDP Endpoints.csv":b"OwningProcess,LocalAddress,LocalPort\n11,0.0.0.0,53\n"})
            with Evidence(root,"unused",verify_fn=fake_verify) as e:t=build_timeline(e)
            self.assertTrue(any(x["fields"].get("protocol")=="udp" and x["fields"]["remote_address"] is None for x in t["events"]))
