"""Reproducible, synthetic positive/negative/tamper campaign; actual verifier required."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import zipfile

from artifacthog_analysis import __version__, casework as c
from artifacthog_analysis.gui_backend import Workspace
from artifacthog_analysis.artifact_catalog import load_inventory, review_copy
from test_timeline import fixture, digest

SERVICE = "System Information/Services.csv"
TASK = "System Information/Scheduled Tasks.json"
CONNECTION = "System Information/Active Connections.csv"
IP = "8.8.8.8"  # inert fixture string only; no DNS or remote queries
SHA = "a" * 64

def require(condition, message):
    if not condition:
        raise AssertionError(message)

def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def verified_report(root):
    listing = root / "SHA256SUMS"
    expected = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and p != listing}
    found = set()
    for line in listing.read_text(encoding="ascii").splitlines():
        checksum, name = line.split("  ", 1)
        require(name in expected and name not in found, "invalid report inventory")
        require(sha(root / name) == checksum, "report checksum mismatch")
        found.add(name)
    require(expected == found, "incomplete report inventory")
    for lang in ("en", "es"):
        require((root/lang/"executive.html").is_file() and (root/lang/"technical.json").is_file(), "missing locale")
    records = [json.loads((root/lang/"technical.json").read_text(encoding="utf-8")) for lang in ("en","es")]
    # Canonical findings retain IDs/provenance, regardless of report language.
    require([{k:v for k,v in x.items() if k!="display"} for x in records[0]["findings"]] == [{k:v for k,v in x.items() if k!="display"} for x in records[1]["findings"]], "localized canonical findings changed")
    return len(found)

def campaign(verifier, desktop=None, evtx_fixture=None):
    results = []
    def passed(name, **metrics):
        results.append({"scenario": name, "status": "pass", **metrics})
    with tempfile.TemporaryDirectory(prefix="artifacthog-campaign-") as tmp:
        base=Path(tmp); db=base/"case.sqlite"; c.init_case(db,"IR-SYNTHETIC-CAMPAIGN")
        windows=base/"windows"; linux=base/"linux"; benign=base/"benign"
        conn=(f"OwningProcess,CreationTime,LocalAddress,RemoteAddress,LocalPort,RemotePort,State\n"
              f"11,2026-01-01T10:01:00Z,10.0.0.10,{IP},1234,443,Established\n").encode()
        extra={SERVICE:b'Name,PathName\nSynthetic,C:\\Windows\\Temp\\sample.exe\n',
               TASK:json.dumps([{"TaskName":"<script>synthetic</script>","Actions":[{"Execute":"C:\\Temp\\sample.exe","Arguments":"SYNTHETIC_SECRET"}]}]).encode(),
               CONNECTION:conn}
        if evtx_fixture:
            extra["Event Viewer/Application.evtx"]=Path(evtx_fixture).read_bytes()
        win=fixture(windows,extra=extra,meta_extra={"ComputerName":"win-synthetic"})
        lp=[{"path":"/etc/ld.so.preload","mode":"-rw-rw-rw-","uid":1000,"size":4,"sha256":SHA},
            {"path":"/etc/systemd/system/synthetic.service","mode":"Lrwxrwxrwx","symlink_target":"../../../tmp/synthetic.service","uid":0,"size":17}]
        auth_lines=[f"2026-01-01T10:01:0{i}Z synthetic sshd[{100+i}]: Failed password for demo from 192.0.2.10 port {1200+i} ssh2" for i in range(5)]
        auth_lines += [f"2026-01-01T10:02:0{i}Z synthetic chpasswd[{200+i}]: pam_unix(chpasswd:chauthtok): password changed for test{i}" for i in range(3)]
        auth_lines += ["Jan  1 10:02:03 synthetic sudo[300]: demo : PWD=/home/demo ; USER=root ; COMMAND=/tmp/synthetic SYNTHETIC_SECRET"]
        auth_bytes=("\n".join(auth_lines)+"\n").encode()
        lin=fixture(linux,"Linux",{
            "logs/classic/auth.log.tail":auth_bytes,
            "system/processes.jsonl":b'{"pid":10,"ppid":"0","name":"parent"}\n{"pid":11,"ppid":"10","name":"child"}\n{"pid":12,"ppid":"10","name":"synthetic","executable":"/memfd:synthetic (deleted)"}\n',
            "network/proc-tcp.txt":b"sl local_address rem_address st\n0: 0A00000A:04D2 08080808:01BB 01\n",
            "persistence/system-files.jsonl":("\n".join(json.dumps(x) for x in lp)+"\n").encode()},
            architecture="amd64",meta_extra={"ComputerName":"linux-synthetic"})
        clean=fixture(benign,extra={SERVICE:b'Name,PathName\nApproved,C:\\Windows\\System32\\svchost.exe\n',
                      TASK:b"[]", CONNECTION:conn.replace(IP.encode(),b"1.1.1.1")},meta_extra={"ComputerName":"benign-synthetic"})
        archive=base/"linux.zip"
        with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED) as z:
            for name,data in sorted(lin.items()):
                z.writestr(name,data)
        sources=[(windows,digest(win["manifest.sha256.csv"])),(archive,sha(archive)),(benign,digest(clean["manifest.sha256.csv"]))]
        for label,(source,expected) in zip(("windows","linux","benign"),sources):
            r=c.ingest(db,label,source,verifier,expected)
            require(r["digest_compared"] and r["status_validated"], "independent verification not established")
            require(r["event_count"]>=3, "missing expected timeline events")
        if evtx_fixture:
            require(any(e["fields"]["event_id"]==731 for e in Workspace(db).events(event_type="windows_event")["events"]), "native EVTX did not enter timeline")
        passed("actual verifier: Windows directory, Linux ZIP, benign directory", acquisitions=3)
        with c.database(db) as handle:
            rows=c.finding_rows(handle)
            actual={host:sorted(f["rule_id"] for f in rows if f["host_id"]==host) for host in ("windows","linux","benign")}
            expected={"windows":["AH-WIN-004","AH-WIN-005"],"linux":["AH-LNX-001","AH-LNX-002","AH-LNX-003","AH-LNX-004","AH-LNX-005","AH-LNX-006","AH-LNX-007","AH-LNX-008"],"benign":[]}
            require(actual==expected, f"rule ground truth mismatch: {actual}")
            require(all(len(r["sha256"])==64 for f in rows for r in f["references"]), "missing source hashes")
            c.add_ioc(handle,"ip:"+IP,"synthetic exact match")
            c.add_ioc(handle,"sha256:"+SHA,"synthetic persistence hash")
            c.review(handle,rows[0]["finding_id"],"investigating","campaign","=SYNTHETIC_NOTE")
            corr=c.correlate(handle)
            require(len(corr["links"])==1 and corr["links"][0]["indicator"]==IP, "unexpected cross-host links")
            require({r["host_id"] for r in corr["links"][0]["references"]}=={"windows","linux"}, "wrong linked hosts")
            require(len(corr["ioc_matches"])==3, "IOC ground truth mismatch")
            require(c.count(handle,"reviews")==1 and corr["limited"], "review or coverage missing")
        passed("candidate detection ground truth including benign negative control", expected_rules=expected)
        passed("cross-host IP, exact IOC, review and coverage", links=1, ioc_matches=3, reviews=1)
        ws=Workspace(db);output=base/"report";ws.report(output,"both")
        count=verified_report(output)
        require("SYNTHETIC_SECRET" not in (output/"en"/"technical.json").read_text(), "raw arguments exported")
        require("<script>synthetic</script>" not in (output/"en"/"technical.html").read_text(), "unescaped HTML")
        require("'=SYNTHETIC_NOTE" in (output/"en"/"reviews.csv").read_text(), "unsafe CSV formula")
        passed("bilingual report, source preservation, escaping and inventory", hashed_files=count)
        tamper=base/"tampered";shutil.copytree(windows,tamper)
        (tamper/SERVICE).write_bytes(b"changed")
        for source,expected_hash in ((tamper,sources[0][1]),(benign,"0"*64),(linux,digest(lin["manifest.sha256.csv"]))):
            try:c.ingest(db,"rejected",source,verifier,expected_hash)
            except ValueError:pass
            else:raise AssertionError("tamper, wrong digest or duplicate manifest accepted")
        with c.database(db,readonly=True) as handle:
            require(c.count(handle,"acquisitions")==3 and not handle.execute("PRAGMA foreign_key_check").fetchall(),"database changed after rejected import")
        require(sha(archive)==sources[1][1] and sha(windows/"manifest.sha256.csv")==sources[0][1],"source changed")
        passed("tampered member, wrong external digest and duplicate manifest rejected; database unchanged")
        if desktop:
            binary_sha=sha(desktop)
            out=base/"desktop-report"
            subprocess.run([str(desktop),"--self-test","--db",str(base/"desktop.sqlite"),
                            "--evidence",str(windows),"--verifier",str(verifier),
                            "--sha256",sources[0][1],"--output",str(out)]+(["--expect-evtx"] if evtx_fixture else []),check=True,timeout=120)
            verified_report(out)
            if evtx_fixture:
                # The exact frozen worker entry point must decode a native synthetic EVTX.
                proc=subprocess.run([str(desktop),"--internal-evtx-worker","--worker",str(evtx_fixture)],
                                    check=True,capture_output=True,timeout=30)
                decoded=json.loads(proc.stdout)
                require(any(e["fields"]["event_id"]==731 for e in decoded["records"]),"frozen native EVTX parser missing fixture")
            # Exercise the new frozen external-replay CLI with public synthetic
            # text, not with any external or enterprise evidence.
            text_source=base/"synthetic-replay.txt"
            text_source.write_bytes(auth_bytes+b"lrwxrwxrwx 1 root root 0 Jan 1 10:01 /proc/12/exe -> /memfd:synthetic (deleted)\n")
            replay_out=base/"replay.json"
            proc=subprocess.run([str(desktop),"linux-replay","--input",str(text_source),"--output",str(replay_out)],timeout=60)
            require(proc.returncode==2,"external replay must disclose unverified input")
            replayed=json.loads(replay_out.read_text(encoding="utf-8"))
            require(replayed["verified_acquisition"] is False and {x["rule_id"] for x in replayed["findings"]}=={"AH-LNX-005","AH-LNX-006","AH-LNX-007","AH-LNX-008"},"frozen Linux replay rules failed")
            # Exercise the frozen catalog CLI and a raw single-file copy with independently verified bytes.
            proc=subprocess.run([str(desktop),"catalog",str(windows),"--verifier",str(verifier),"--sha256",sources[0][1]],check=True,capture_output=True,timeout=60)
            catalog=json.loads(proc.stdout)
            require(any(a["path"]==SERVICE for a in catalog["artifacts"]) and catalog["digest_compared"],"frozen catalog failed")
            copy=base/"review-copy"
            subprocess.run([str(desktop),"catalog",str(windows),"--verifier",str(verifier),"--sha256",sources[0][1],"--select",SERVICE,"--output",str(copy),"--acknowledge-raw"],check=True,timeout=60)
            require(sha(copy/"artifact.csv")==sha(windows/SERVICE),"frozen review copy differs")
            ai=base/"ai-ready"
            proc=subprocess.run([str(desktop),"ai-export",str(archive),"--verifier",str(verifier),
                                 "--sha256",sources[1][1],"--output",str(ai),"--chunk-records","2"],timeout=120)
            require(proc.returncode in (0,2) and not (ai/"INCOMPLETE").exists(),"frozen AI export failed")
            listing=(ai/"SHA256SUMS").read_text(encoding="ascii").splitlines()
            found=set()
            for line in listing:
                checksum,name=line.split("  ",1);require(sha(ai/name)==checksum,"AI derivative checksum mismatch");found.add(name)
            require(found=={p.name for p in ai.iterdir() if p.name!="SHA256SUMS"},"AI derivative inventory incomplete")
            auth=list(ai.glob("authentication_*.jsonl"))
            require(len(auth)>1,"AI authentication chunks missing")
            require(all("SYNTHETIC_SECRET" not in p.read_text(encoding="ascii") and "192.0.2.10" not in p.read_text(encoding="ascii") for p in auth),"AI privacy policy failed")
            require((ai/"03_evidence_gaps.json").is_file() and (ai/"04_timeline_index.json").is_file(),"quality/clock index missing")
            require((ai/"ANALYSIS_PROMPT_EN.md").is_file() and (ai/"ANALYSIS_PROMPT_ES.md").is_file(),"bilingual AI prompt missing")
            process=json.loads(next(ai.glob("processes_*.jsonl")).read_text().splitlines()[1])
            require(process["timestamp_utc"] is None and process["observation_utc"] is not None,"observation clock incorrectly exported as event time")
            adaptive=base/"adaptive-ir"
            subprocess.run([str(desktop),"adaptive-ir","--input",str(ai),"--sha256",sha(ai/"SHA256SUMS"),"--scenario","cryptomining","--output",str(adaptive)],check=True,timeout=60)
            adaptive_plan=json.loads((adaptive/"adaptive_plan.json").read_text())
            require(adaptive_plan["execution_authorized"] is False and adaptive_plan["actions"] and adaptive_plan["derivative_inventory_sha256"]==sha(ai/"SHA256SUMS"),"adaptive plan contract failed")
            require((adaptive/"PLAN_ES.md").is_file() and (adaptive/"PLAN_EN.md").is_file(),"adaptive bilingual report missing")
            for line in (adaptive/"SHA256SUMS").read_text().splitlines():
                checksum,name=line.split("  ",1);require(sha(adaptive/name)==checksum,"adaptive plan checksum mismatch")
            # Native multi-host verification and export: actual directory and ZIP,
            # shared pseudonym policy, independent source coverage and checksum inventory.
            approved=base/"approved.json"
            approved.write_text(json.dumps({"schema":"artifacthog.enterprise.case/1","case_id":"synthetic-enterprise",
                "sources":[{"host_id":label,"path":str(source),"sha256":expected}
                           for label,(source,expected) in zip(("windows","linux"),sources[:2])]}),encoding="utf-8")
            bundle=base/"enterprise"
            proc=subprocess.run([str(desktop),"enterprise","bundle","--manifest",str(approved),
                                 "--verifier",str(verifier),"--output",str(bundle)],timeout=120)
            require(proc.returncode==2 and not (bundle/"INCOMPLETE").exists(),"enterprise bundle incomplete")
            context=json.loads((bundle/"00_incident_context.json").read_text(encoding="utf-8"))
            require(context["hosts"]==2 and all(r["external_digest_compared"] for r in context["sources"]),"enterprise verification missing")
            require((bundle/"overview_en.html").is_file() and (bundle/"overview_es.html").is_file(),"enterprise report locales missing")
            for line in (bundle/"SHA256SUMS").read_text(encoding="utf-8").splitlines():
                checksum,name=line.split("  ",1)
                require(sha(bundle/name)==checksum,"enterprise derivative digest mismatch")
            require(not list(bundle.rglob("*.sqlite")),"raw case db disclosed")
            multihost=base/"multihost"
            subprocess.run([str(desktop),"multihost","--input",str(bundle),"--sha256",sha(bundle/"SHA256SUMS"),"--output",str(multihost),"--scenario","lateral-movement"],check=True,timeout=120)
            investigation=json.loads((multihost/"00_investigation.json").read_text())
            require(len(investigation["hosts"])==2 and investigation["acquisitions"]==2 and investigation["timeline_records"]>0 and investigation["execution_authorized"] is False,"frozen multi-host investigation failed")
            require((multihost/"INVESTIGATION_EN.md").is_file() and (multihost/"INVESTIGATION_ES.md").is_file(),"multi-host report locales missing")
            require(not (multihost/"INCOMPLETE").exists(),"multi-host output incomplete")
            for line in (multihost/"SHA256SUMS").read_text().splitlines():
                checksum,name=line.split("  ",1);require(sha(multihost/name)==checksum,"multi-host derivative checksum mismatch")
            require(investigation["candidate_links"]==0,"snapshot-only IP must not produce a source-clock candidate")
            # Positive native control: deliberately match the Windows remote
            # address to an independently acquired, explicitly clocked Linux SSH event.
            peer=base/"peer-linux"
            peer_records=fixture(peer,"Linux",{
                "logs/classic/auth.log.tail":f"2026-01-01T10:02:00Z synthetic sshd[51]: Accepted publickey for synthetic from {IP} port 1234 ssh2\n".encode()
            },architecture="amd64",meta_extra={"ComputerName":"peer-synthetic"})
            positive_manifest=base/"peer-approved.json"
            positive_manifest.write_text(json.dumps({"schema":"artifacthog.enterprise.case/1","case_id":"synthetic-peer-control",
                "sources":[{"host_id":"windows","path":str(windows),"sha256":sources[0][1]},
                           {"host_id":"peer","path":str(peer),"sha256":digest(peer_records["manifest.sha256.csv"])}]}),encoding="utf-8")
            positive_bundle=base/"peer-enterprise"
            proc=subprocess.run([str(desktop),"enterprise","bundle","--manifest",str(positive_manifest),
                                 "--verifier",str(verifier),"--output",str(positive_bundle)],timeout=120)
            require(proc.returncode in (0,2) and not (positive_bundle/"INCOMPLETE").exists(),"positive peer bundle failed")
            positive=base/"peer-investigation"
            subprocess.run([str(desktop),"multihost","--input",str(positive_bundle),"--sha256",sha(positive_bundle/"SHA256SUMS"),"--output",str(positive),"--window-seconds","120"],check=True,timeout=120)
            positives=json.loads((positive/"02_candidate_links.json").read_text())["links"]
            require(len(positives)==1 and positives[0]["type"]=="shared_peer_ip_source_time" and positives[0]["gap_seconds"]==60,"frozen source-clock candidate ground truth failed")
            # Native extracted binary readers exercised in the frozen desktop.
            from test_deep_323 import pf,usn,mft
            from corpus_327 import amcache,system,shim_blob
            for kind,data in (("prefetch",pf()),("usn",usn()),("mft",mft()),("amcache",amcache()),("shimcache",system()),("shimcache-blob",shim_blob())):
                raw=base/(kind+".bin");raw.write_bytes(data);dest=base/(kind+"-native")
                subprocess.run([str(desktop),"native-windows","--input",str(raw),"--sha256",sha(raw),"--kind",kind,"--output",str(dest)],check=True,timeout=60)
                record=json.loads((dest/"native_events.jsonl").read_text().splitlines()[0])
                require(record["evidence"]["sha256"]==sha(raw),"native source digest missing")
                require(not (dest/"INCOMPLETE").exists(),"native derivative incomplete")
            import struct,uuid
            header=bytearray(76);struct.pack_into("<I",header,0,76)
            header[4:20]=uuid.UUID("00021401-0000-0000-c000-000000000046").bytes_le
            struct.pack_into("<QQQ",header,28,133801632000000000,133801632000000010,133801632000000020)
            raw=base/"synthetic.lnk";raw.write_bytes(header+b"NEVER_EXPORT_ARGS")
            lnk=base/"lnk-native"
            subprocess.run([str(desktop),"native-windows","--input",str(raw),"--sha256",sha(raw),"--kind","lnk-header","--output",str(lnk)],check=True,timeout=60)
            require(json.loads((lnk/"coverage.json").read_text())["records"]==3 and "NEVER_EXPORT_ARGS" not in (lnk/"native_events.jsonl").read_text(),"bounded frozen Shell Link header failed")
            bridge=base/"chronoforge"
            subprocess.run([str(desktop),"chronoforge-export","--input",str(bundle),"--sha256",sha(bundle/"SHA256SUMS"),"--output",str(bridge)],check=True,timeout=120)
            require(json.loads((bridge/"bridge-index.json").read_text())["events"]>0,"empty ChronoForge bridge")
            bridge_summary=json.loads((bridge/"bridge-index.json").read_text())
            require(bridge_summary["revision"]==2 and bridge_summary["contextual_records_retained"]>0 and len(bridge_summary["acquisitions"])==2,"advanced bridge lineage missing")
            from test_chronoforge_334 import synthetic_case, REVIEW
            cf_case=base/"cf-case-fixture";citation=synthetic_case(bridge,cf_case)
            cf_request=base/"cf-request.json";cf_request.write_text(json.dumps({"schema":REVIEW,"citations":[citation]}))
            cf_review=base/"cf-review"
            subprocess.run([str(desktop),"chronoforge-review","--bridge",str(bridge),"--sha256",sha(bridge/"SHA256SUMS"),"--case",str(cf_case),"--case-sha256",sha(cf_case/"manifest.json"),"--request",str(cf_request),"--output",str(cf_review)],check=True,timeout=120)
            cf_result=json.loads((cf_review/"citation-review.json").read_text())
            require(len(cf_result["citations"])==1 and cf_result["execution_authorized"] is False and cf_result["citations"][0]["reference"]["time_basis"]=="source","frozen citation review failed")
            require(not (cf_review/"INCOMPLETE").exists(),"citation review incomplete")
            # Native governance: independently minimized share/map, exact
            # citation return, signed operator history and negative anchor test.
            gov_share=base/"gov-share";gov_private=base/"gov-private"
            subprocess.run([str(desktop),"governance","share","--input",str(bundle),"--sha256",sha(bundle/"SHA256SUMS"),"--output",str(gov_share),"--private-output",str(gov_private)],check=True,timeout=120)
            gov_context=json.loads((gov_share/"00_share_context.json").read_text())
            require(gov_context["approved_for_disclosure"] is False and len(gov_context["acquisitions"])==2 and gov_context["counts"]["records"]>0,"governed share contract failed")
            require(not (gov_share/"INCOMPLETE").exists() and not (gov_private/"INCOMPLETE").exists(),"governance output incomplete")
            gov_row=json.loads(next(gov_share.glob("*.jsonl")).read_text().splitlines()[0])
            require("evidence" not in gov_row and "artifact_sha256" not in gov_row,"private lineage leaked into share")
            gov_request=base/"gov-request.json";gov_request.write_text(json.dumps({"schema":"artifacthog.governance.citations/1","citations":[gov_row["reference_id"]]}))
            gov_review=base/"gov-review"
            subprocess.run([str(desktop),"governance","resolve","--share",str(gov_share),"--share-sha256",sha(gov_share/"SHA256SUMS"),"--private",str(gov_private),"--private-sha256",sha(gov_private/"SHA256SUMS"),"--source",str(bundle),"--source-sha256",sha(bundle/"SHA256SUMS"),"--request",str(gov_request),"--output",str(gov_review)],check=True,timeout=120)
            gov_result=json.loads((gov_review/"citation-review.json").read_text())
            require(gov_result["claim_validated"] is False and gov_result["citations"][0]["reference"]["artifact_sha256"],"GOV source binding failed")
            from test_governance_335 import test_roster
            trust,keys=test_roster(base)
            ledger=None;subject=sha(gov_share/"SHA256SUMS")
            for i,(actor,action) in enumerate((("custodian-a","register"),("custodian-a","verify"),("reviewer","approve_share")),1):
                dest=base/f"governance-ledger-{i}.json"
                args=[str(desktop),"governance","append","--trust",str(trust),"--trust-sha256",sha(trust),"--key",str(keys[actor]),"--actor",actor,"--action",action,"--kind","ai_share","--subject",subject,"--output",str(dest)]
                if ledger:args+=["--previous",str(ledger),"--previous-sha256",sha(ledger)]
                subprocess.run(args,check=True,timeout=60);ledger=dest
            command=[str(desktop),"governance","verify","--ledger",str(ledger),"--sha256",sha(ledger),"--trust",str(trust),"--trust-sha256",sha(trust)]
            verified=json.loads(subprocess.check_output(command,timeout=60))
            require(verified["valid"] and verified["entries"]==3 and verified["subjects"][subject]["share_decision"]["action"]=="approve_share","frozen signed ledger failed")
            command[command.index("--sha256")+1]="0"*64
            require(subprocess.run(command,timeout=60).returncode==1,"wrong custody anchor accepted")


            packet=base/"ai-review"
            proc=subprocess.run([str(desktop),"ai-review","prepare","--input",str(bridge),"--sha256",sha(bridge/"SHA256SUMS"),"--output",str(packet)],timeout=120)
            require(proc.returncode in (0,2) and not (packet/"INCOMPLETE").exists(),"review packet incomplete")
            row=json.loads((packet/"review_events.jsonl").read_text().splitlines()[0])
            response=base/"model-response.json"
            review={"schema":"artifacthog.ai_review/1","hypotheses":[{"claim":"Synthetic candidate","confidence":"low","evidence_ids":[row["reference_id"]],"alternative":"Benign activity"}]}
            response.write_text(json.dumps(review),encoding="utf-8")
            cmd=[str(desktop),"ai-review","validate","--packet",str(packet),"--sha256",sha(packet/"SHA256SUMS"),"--response",str(response)]
            subprocess.run(cmd,check=True,timeout=60)
            # Independent additional packet, not an overlapping export of the original case.
            additional=base/"additional-src"
            extra=fixture(additional,"Linux",{"logs/classic/auth.log.tail":b"2026-01-02T03:04:06Z synthetic sshd[101]: Failed password for test from 192.0.2.8 port 1235 ssh2\n"},architecture="amd64",meta_extra={"ComputerName":"additional-synthetic"})
            extra_ai=base/"additional-ai";extra_review=base/"additional-review"
            proc=subprocess.run([str(desktop),"ai-export",str(additional),"--verifier",str(verifier),"--sha256",digest(extra["manifest.sha256.csv"]),"--output",str(extra_ai)],timeout=120)
            require(proc.returncode in (0,2),"additional AI export failed")
            proc=subprocess.run([str(desktop),"ai-review","prepare","--input",str(extra_ai),"--sha256",sha(extra_ai/"SHA256SUMS"),"--output",str(extra_review)],timeout=120)
            require(proc.returncode in (0,2),"additional review packet failed")
            plan=base/"corroboration-plan.json"
            plan.write_text(json.dumps({"schema":"artifacthog.hypothesis_plan/1","tests":[{"hypothesis_index":1,"event_type":"log_event","start_utc":"2026-01-02T03:00:00Z","end_utc":"2026-01-02T04:00:00Z","support":{"action":"ssh_failure"},"counter":{"action":"ssh_success"},"min_count":1}]}),encoding="utf-8")
            output=base/"corroboration"
            proc=subprocess.run([str(desktop),"ai-review","corroborate","--packet",str(packet),"--sha256",sha(packet/"SHA256SUMS"),"--response",str(response),"--additional",str(extra_review),"--additional-sha256",sha(extra_review/"SHA256SUMS"),"--plan",str(plan),"--output",str(output)],timeout=120)
            require(proc.returncode==2 and json.loads((output/"corroboration.json").read_text())["results"][0]["status"]=="supporting_observations","frozen corroboration failed")
            review["hypotheses"][0]["evidence_ids"]=["AH:"+"0"*32];response.write_text(json.dumps(review),encoding="utf-8")
            require(subprocess.run(cmd,timeout=60).returncode==1,"invented citation was accepted")
            require(sha(desktop)==binary_sha, "desktop binary changed during validation")
            passed("standalone native GUI: verified import, event search, bilingual report and checksum verification",
                   frozen_evtx_checked=bool(evtx_fixture), binary_sha256=binary_sha, linux_replay_checked=True, artifact_catalog_checked=True, ai_export_checked=True, enterprise_bundle_checked=True, native_windows_checked=True, chronoforge_bridge_checked=True, ai_review_checked=True, registry_corpus_checked=True, additional_corroboration_checked=True, evidence_quality_checked=True, adaptive_ir_checked=True, multihost_checked=True, chronoforge_advanced_checked=True, governance_checked=True, lnk_header_checked=True)
    return results

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verifier",required=True,type=Path)
    parser.add_argument("--desktop",type=Path)
    parser.add_argument("--evtx-fixture",type=Path)
    parser.add_argument("--output",required=True,type=Path)
    a=parser.parse_args()
    require(a.verifier.is_file(),"real verifier required")
    result={"schema":"artifacthog.validation/1","suite":__version__,"source_commit":os.environ.get("GITHUB_SHA","local"),
            "host":platform.system(),"scope":"Synthetic fixtures only; no live endpoint or tenant certification.",
            "scenarios":campaign(a.verifier.resolve(),a.desktop.resolve() if a.desktop else None,a.evtx_fixture)}
    with a.output.open("x",encoding="utf-8") as f:json.dump(result,f,indent=2);f.write("\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    main()
