"""Offline investigation of an independently hash-recorded enterprise bundle."""
import argparse
from collections import Counter, defaultdict
import csv
import datetime as dt
import json
import re

from . import __version__
from .adaptive_ir import assess_bundle, metadata, count, SCENARIOS
from .ai_export import SCHEMA as AI_SCHEMA, PEER_IP_FIELDS, encoded, write_json
from .derivatives import Derivatives, AID, CHUNK, MAX_CHECKSUMS, seal
from .enterprise import SCHEMA as ENTERPRISE_SCHEMA, MAX_SOURCES
from .evidence import safe_output
from .report import exclusive
from .timeline import timestamp

SCHEMA = "artifacthog.multihost/1"
HOST = re.compile(r"host-[a-f0-9]{20}\Z")
EXPORT_ID = re.compile(r"[a-f0-9]{24}\Z")
MAX_ROWS = 500000
MAX_RETAINED = 50000
MAX_LINKS = 2000
CLOCKS={"source","journal_reception","artifact_timestamp","provider_aggregate","operator_context",
        "collector_end_observation","collector_observation","unresolved_source"}
LOCATORS={"one_based_decoded_scca_offset","one_based_byte_offset","registry_value_logical_offset","ese_table_logical_row",
          "evtx_record_ordinal","csv_logical_record","json_array_ordinal","decompressed_line_ordinal","one_based_line_ordinal"}
EVENT_TYPES={"process","process_cpu","network_connection","socket_owner","log_event","audit_event",
             "software_install_event","windows_event","web_event","application_log","prefetch_run","amcache_inventory",
             "shimcache_metadata","lnk_target_metadata","srum_network_usage","mft_timestamp","usn_change"}
PRIVACY = "within-export pseudonyms (not guaranteed anonymous)"
NOTICE = ("Candidate relationships, not confirmed incidents, authenticated host identities or proof of "
          "lateral movement. Shared infrastructure, copied evidence and clock skew can mislead. "
          "No execution or upload; verify original evidence and applicability.")

class AcquisitionView:
    """A child inventory bound to the verified outer inventory without rewalking files."""
    def __init__(self, parent, folder):
        self.parent, self.folder = parent, folder
        prefix = folder + "/"
        sums = prefix + "SHA256SUMS"
        raw = parent.read(sums, MAX_CHECKSUMS)
        self.sha = parent.members[sums]
        self.members = {}
        for line in raw.decode("ascii").splitlines():
            match = re.fullmatch(r"([a-f0-9]{64})  ([^/\\]+)", line)
            if not match:
                raise ValueError("invalid child inventory")
            sha, name = match.groups()
            if name in self.members or name == "SHA256SUMS" or name == "INCOMPLETE":
                raise ValueError("duplicate or incomplete child inventory")
            self.members[name] = sha
        expected = {name[len(prefix):]: sha for name, sha in parent.members.items()
                    if name.startswith(prefix) and name != sums}
        if self.members != expected:
            raise ValueError("child and parent inventory mismatch")
    def read(self, name, cap):
        if name not in self.members:
            raise ValueError("unlisted child member")
        return self.parent.read(self.folder + "/" + name, cap)

def digest_value(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError("invalid acquisition digest")
    return value

def source_context(parent):
    overview = metadata(parent, "00_incident_context.json", ENTERPRISE_SCHEMA)
    sources = overview.get("sources")
    if not isinstance(sources, list) or not 2 <= len(sources) <= MAX_SOURCES or type(overview.get("limited")) is not bool:
        raise ValueError("expected two or more verified acquisition sources")
    folders, hosts, evidence, manifests, exports = set(), set(), set(), set(), set()
    result = []
    for source in sources:
        if not isinstance(source, dict):
            raise ValueError("invalid enterprise source")
        folder, host = source.get("folder"), source.get("host")
        if not isinstance(folder, str) or not re.fullmatch(r"acquisition_[0-9]{3}", folder) or folder in folders or not isinstance(host, str) or not HOST.fullmatch(host):
            raise ValueError("invalid or duplicate acquisition folder/host label")
        if source.get("platform") not in {"Linux", "Windows"} or source.get("external_digest_compared") is not True or type(source.get("limited")) is not bool:
            raise ValueError("invalid acquisition verification state")
        sha, manifest = digest_value(source.get("evidence_sha256")), digest_value(source.get("manifest_sha256"))
        if sha in evidence or manifest in manifests:
            raise ValueError("duplicate original evidence or manifest")
        if source.get("coverage") != folder + "/01_collection_coverage.json" or source.get("index") != folder + "/02_artifact_index.json":
            raise ValueError("inconsistent child metadata paths")
        child = AcquisitionView(parent, folder)
        context = metadata(child, "00_case_context.json", AI_SCHEMA)
        export_id = context.get("export_id")
        if not isinstance(export_id, str) or not EXPORT_ID.fullmatch(export_id) or export_id in exports:
            raise ValueError("invalid or duplicate child export identity")
        for key in ("host", "platform", "evidence_sha256", "manifest_sha256", "external_digest_compared"):
            if context.get(key) != source.get(key):
                raise ValueError("enterprise/child context mismatch")
        if context.get("privacy") != PRIVACY:
            raise ValueError("pseudonymized enterprise input required")
        folders.add(folder); hosts.add(host); evidence.add(sha); manifests.add(manifest); exports.add(export_id)
        result.append((source, child, context))
    if len(hosts) < 2 or overview.get("hosts") != len(hosts):
        raise ValueError("two distinct operator host labels required")
    if {name.split("/")[0] for name in parent.members if "/" in name} != folders:
        raise ValueError("unlisted acquisition directory")
    return overview, sorted(result, key=lambda x:x[0]["folder"])

def chunk_catalog(child, context):
    catalog = metadata(child, "02_artifact_index.json", AI_SCHEMA, context["export_id"])
    artifacts, chunks = catalog.get("artifacts"), catalog.get("chunks")
    if not isinstance(artifacts, list) or not isinstance(chunks, list) or len(artifacts)>20000 or len(chunks)>10000:
        raise ValueError("invalid catalog size")
    index = {}
    for item in artifacts:
        if not isinstance(item, dict) or not isinstance(item.get("artifact_id"), str) or not AID.fullmatch(item["artifact_id"]) or item["artifact_id"] in index:
            raise ValueError("invalid artifact identity")
        digest_value(item.get("sha256"))
        index[item["artifact_id"]] = item
    by_name = {}
    for item in chunks:
        if not isinstance(item, dict):
            raise ValueError("invalid chunk metadata")
        name = item.get("file")
        if not isinstance(name, str) or "/" in name or not CHUNK.fullmatch(name) or name in by_name or name not in child.members or item.get("sha256") != child.members[name] or item.get("category") != name.rsplit("_", 1)[0]:
            raise ValueError("invalid chunk identity")
        if not 1 <= count(item.get("records")) <= 10000:
            raise ValueError("invalid chunk record count")
        by_name[name] = item
    if set(by_name) != {name for name in child.members if CHUNK.fullmatch(name)}:
        raise ValueError("chunk catalog incomplete")
    return index, by_name

def reference(context, folder, chunk, chunk_sha, ordinal, ref):
    # Only structured, validated identifiers, never names, raw fields or paths.
    return {"host":context["host"], "acquisition":folder, "export_id":context["export_id"],
            "evidence_sha256":context["evidence_sha256"],"artifact_id":ref["artifact_id"],
            "artifact_sha256":ref["sha256"],"record":ref["record"],"chunk":chunk,
            "chunk_sha256":chunk_sha,"chunk_row":ordinal,
            "locator":ref.get("locator") if ref.get("locator") in LOCATORS else None}

def common_origin(left, right):
    # Identical artifact bytes across labels are not independent corroboration.
    return left["reference"]["artifact_sha256"] == right["reference"]["artifact_sha256"]

def time_key(stamp):
    return dt.datetime.fromisoformat(stamp.replace("Z","+00:00"))

def correlate(ip_rows, hash_rows, window):
    """Bounded representative peer/hash pairs; no attribution or transitive edges."""
    links, omitted, overlaps = {}, 0, 0
    def add(kind, token, a, b, delta):
        nonlocal omitted, overlaps
        if common_origin(a,b):
            overlaps += 1
            return
        a,b = sorted((a,b), key=lambda x:x["reference"]["host"])
        key=(kind,token,a["reference"]["host"],b["reference"]["host"])
        candidate={"type":kind,"indicator":token,"host_pair":[key[2],key[3]],
                   "gap_seconds":delta,"references":[a,b],"confidence":"candidate"}
        if key in links:
            if delta is not None and delta < links[key]["gap_seconds"]:
                links[key]=candidate
        elif len(links)<MAX_LINKS:
            links[key]=candidate
        else:
            omitted+=1
    for token, rows in sorted(ip_rows.items()):
        latest={}
        for item in sorted(rows,key=lambda x:(x["timestamp_utc"],x["reference"]["acquisition"],x["reference"]["chunk"],x["reference"]["chunk_row"])):
            now=time_key(item["timestamp_utc"])
            for other, prev in sorted(latest.items()):
                if other==item["reference"]["host"]:continue
                gap=(now-time_key(prev["timestamp_utc"])).total_seconds()
                if 0<=gap<=window:
                    add("shared_peer_ip_source_time",token,prev,item,gap)
            latest[item["reference"]["host"]]=item
    for token, rows in sorted(hash_rows.items()):
        # Hash inventory establishes neither execution nor simultaneity.
        first={}
        for item in rows:
            first.setdefault(item["reference"]["host"],item)
        hosts=sorted(first)
        for i,host in enumerate(hosts):
            for other in hosts[i+1:]:
                add("shared_file_content_hash_inventory",token,first[host],first[other],None)
    return [dict(link,link_id=f"link-{i:05d}") for i,(_,link) in enumerate(sorted(links.items()),1)], omitted, overlaps

def investigate(source, expected, output, scenario="general", window=1800):
    if scenario not in SCENARIOS or scenario=="custom":
        raise ValueError("select a built-in investigation scenario")
    if type(window) is not int or not 1<=window<=86400:
        raise ValueError("invalid correlation window")
    bundle=Derivatives(source,expected)
    overview, sources=source_context(bundle)
    plans=[]; host_summary=defaultdict(list); timeline=[]; ips=defaultdict(list); hashes=defaultdict(list)
    scanned=0
    # Equal per-acquisition limits avoid starving later hosts; no implicit chronology.
    cap=MAX_RETAINED//len(sources)
    for src, child, context in sources:
        folder=src["folder"]
        plan=assess_bundle(child,scenario)
        index, chunks=chunk_catalog(child,context)
        stats=Counter(); clocks=Counter()
        for name, info in sorted(chunks.items()):
            rows=bundle.records(folder+"/"+name)
            header=next(rows)
            for key in ("host","platform","export_id","evidence_sha256","manifest_sha256","external_digest_compared","privacy"):
                if header.get(key)!=context.get(key):
                    raise ValueError("chunk/acquisition context mismatch")
            if header.get("category")!=info["category"]:
                raise ValueError("chunk category mismatch")
            n=0
            for ordinal,row in enumerate(rows,2):
                n+=1;scanned+=1
                if scanned>MAX_ROWS:raise ValueError("multi-host scan row cap")
                ref=row["evidence"]; item=index.get(ref["artifact_id"])
                if item is None or ref["sha256"]!=item["sha256"] or ref.get("name")!=item.get("name") or row.get("category")!=info["category"]:
                    raise ValueError("row/artifact index mismatch")
                kind=row["record_kind"]
                fields=row.get("fields")
                # All rows are validated independently of retention limits.
                if kind in {"event","inventory","web_access"} and not isinstance(fields,dict):
                    raise ValueError("invalid derivative fields")
                r=reference(context,folder,name,info["sha256"],ordinal,ref)
                if kind=="event":
                    basis=row.get("time_basis")
                    if not isinstance(basis,str) or basis not in CLOCKS:
                        raise ValueError("unsupported clock basis")
                    stamp, obs=timestamp(row.get("timestamp_utc")),timestamp(row.get("observation_utc"))
                    if (row.get("timestamp_utc") is not None and stamp is None) or (row.get("observation_utc") is not None and obs is None):
                        raise ValueError("invalid clock timestamp")
                    if basis=="source" and (stamp is None or obs is not None):
                        raise ValueError("invalid source time")
                    if basis in {"collector_end_observation","collector_observation","unresolved_source"} and stamp is not None:
                        raise ValueError("observation incorrectly marked as event time")
                    clocks[basis]+=1
                    if stats["timeline_retained"]>=cap:
                        stats["timeline_omitted"]+=1
                    else:
                        timeline.append({"schema":SCHEMA,"record_kind":"event","category":info["category"],"event_type": row.get("event_type") if row.get("event_type") in EVENT_TYPES else "other","time_basis":basis,
                                         "timestamp_utc":stamp,"observation_utc":obs,"reference":r})
                        stats["timeline_retained"]+=1
                    scopes=row.get("peer_ip_scopes",{})
                    if not isinstance(scopes,dict) or any(k not in PEER_IP_FIELDS or v not in {"global","non_global","excluded",None} for k,v in scopes.items()):
                        raise ValueError("invalid peer scope")
                    seen=set()
                    if basis=="source":
                        for role in sorted(PEER_IP_FIELDS):
                            token=fields.get(role)
                            if not isinstance(token,str) or not re.fullmatch(r"ip-[a-f0-9]{20}",token) or token in seen:
                                continue
                            seen.add(token)
                            scope=scopes.get(role)
                            if scope not in {"global","non_global"}:
                                stats["legacy_or_excluded_peers"]+=1;continue
                            if stats["peer_retained"]>=cap:
                                stats["peer_omitted"]+=1;continue
                            ips[token].append({"reference":r,"timestamp_utc":stamp,"time_basis":"source","peer_role":role,"peer_scope":scope})
                            stats["peer_retained"]+=1
                elif kind=="inventory" and item.get("name")=="persistence/system-files.jsonl":
                    token=fields.get("sha256")
                    if isinstance(token,str) and re.fullmatch(r"hash-[a-f0-9]{20}",token):
                        if stats["hash_retained"]>=cap:
                            stats["hash_omitted"]+=1
                        else:
                            hashes[token].append({"reference":r,"timestamp_utc":None,"time_basis":"inventory_only"})
                            stats["hash_retained"]+=1
                stats["rows_scanned"]+=1
            if n!=info["records"]:
                raise ValueError("chunk record count mismatch")
        plan["host"]=context["host"];plan["acquisition"]=folder
        plan["clock_counts"]=dict(clocks);plan["investigation_counts"]=dict(stats)
        plans.append(plan)
        host_summary[context["host"]].append(folder)
    links, omitted, overlaps=correlate(ips,hashes,window)
    timeline.sort(key=lambda e:(e["time_basis"]!="source",e["time_basis"],e["timestamp_utc"] or e["observation_utc"] or "",e["reference"]["acquisition"],e["reference"]["chunk"],e["reference"]["chunk_row"]))
    link_counts=Counter(tuple(l["host_pair"]) for l in links)
    result={"schema":SCHEMA,"analysis_version":__version__,"source_inventory_sha256":bundle.sha,"scenario":scenario,
            "hosts":[{"host":h,"acquisitions":v} for h,v in sorted(host_summary.items())],
            "acquisitions":len(plans),"input_reported_limited":overview["limited"],
            "rows_scanned":scanned,"timeline_records":len(timeline),"candidate_links":len(links),
            "candidate_link_cap_omissions":omitted,"same_artifact_overlap_exclusions":overlaps,
            "window_seconds":window,"peer_observation_policy":"explicit source-time peer scopes only; legacy and excluded scopes not correlated",
            "limits":{"scan_rows":MAX_ROWS,"retained_per_acquisition_per_kind":cap,"candidate_links":MAX_LINKS},
            "limited":overview["limited"] or bool(omitted or overlaps) or any(p["input_reported_limited"] or any(p["investigation_counts"].get(k,0) for k in ("timeline_omitted","peer_omitted","hash_omitted","legacy_or_excluded_peers")) for p in plans),
            "execution_authorized":False,"notice":NOTICE}
    target=safe_output(output,source);target.mkdir(mode=0o700)
    with exclusive(target/"INCOMPLETE") as f:f.write("Incomplete multi-host investigation.\n")
    write_json(target/"00_investigation.json",result)
    write_json(target/"01_acquisition_plans.json",{"schema":SCHEMA,"source_inventory_sha256":bundle.sha,"plans":plans})
    write_json(target/"02_candidate_links.json",{"schema":SCHEMA,"source_inventory_sha256":bundle.sha,"links":links,
               "notice":NOTICE+" Hash inventory candidates have no event clock or execution claim."})
    with exclusive(target/"03_timeline.jsonl") as f:
        f.write(encoded({"schema":SCHEMA,"record_kind":"context","source_inventory_sha256":bundle.sha,"notice":NOTICE}).decode("ascii"))
        for row in timeline:f.write(encoded(row).decode("ascii"))
    with exclusive(target/"host_pairs.csv") as f:
        writer=csv.writer(f);writer.writerow(("host_a","host_b","candidate_links"))
        for pair,n in sorted(link_counts.items()):writer.writerow((*pair,n))
    for lang in ("EN","ES"):
        with exclusive(target/f"INVESTIGATION_{lang}.md") as f:
            if lang=="EN":
                f.write("# Multi-host forensic investigation\n\n"+NOTICE+"\n\nStart with acquisition plans and coverage. Verify each candidate against original evidence. Non-source clocks are not event time; file hash inventory is not proof of execution.\n\n")
            else:
                f.write("# Investigación forense multihost\n\nLos vínculos son candidatos, no incidentes confirmados ni prueba de movimiento lateral. Las etiquetas de equipos no autentican su identidad. Revisa cobertura, evidencias originales y explicaciones alternativas. Los relojes no fuente no son tiempo de evento; un hash de inventario no demuestra ejecución. No se ejecutan acciones ni se envían datos.\n\n")
            f.write(f"Hosts / Equipos: {len(host_summary)}\n\nAcquisitions / Adquisiciones: {len(plans)}\n\nCandidate links / Vínculos candidatos: {len(links)}\n\nInput SHA256SUMS: `{bundle.sha}`\n\n")
            for p in plans:f.write(f"- {p['host']} / {p['acquisition']} ({p['platform']}): {len(p['actions'])} review / revisión\n")
            f.write("\nSee / Consulta `01_acquisition_plans.json`, `02_candidate_links.json`, `03_timeline.jsonl`.\n")
    seal(target)
    return result

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("input","sha256","output"):parser.add_argument("--"+key,required=True)
    parser.add_argument("--scenario",choices=tuple(s for s in SCENARIOS if s!="custom"),default="general")
    parser.add_argument("--window-seconds",type=int,default=1800)
    a=parser.parse_args(argv)
    try:
        result=investigate(a.input,a.sha256,a.output,a.scenario,a.window_seconds)
    except (ValueError,OSError,TypeError,KeyError,RecursionError):
        parser.exit(2,"Multi-host investigation failed; check verified inputs, bounds and metadata.\n")
    print(json.dumps({"hosts":len(result["hosts"]),"acquisitions":result["acquisitions"],"candidate_links":result["candidate_links"],"limited":result["limited"],"execution_authorized":False}))
    return 0
if __name__=="__main__":raise SystemExit(main())
