"""Conservative coverage assessment of verified acquisition and parser outcomes.

A capability is not a detection rule. The matrix lists representative sources,
not every possible enterprise application/path. Never infer absence of activity.
"""
from collections import Counter

SCHEMA = "artifacthog.evidence_quality/1"
# Exact collector paths, or explicit prefixes ending with a slash.
MATRIX = {
    "Windows": {
        "volatile_processes": ("System Information/Processes.csv",),
        "network_connections": ("System Information/Active Connections.csv", "System Information/UDP Endpoints.csv"),
        "authentication": ("Event Viewer/Security.evtx", "Event Viewer/Microsoft-Windows-TerminalServices-LocalSessionManager_Operational.evtx"),
        "process_execution": ("Event Viewer/Microsoft-Windows-Sysmon_Operational.evtx", "Event Viewer/Microsoft-Windows-PowerShell_Operational.evtx", "Native Windows/Prefetch/"),
        "execution_metadata": ("Native Windows/Amcache.hve", "Native Windows/Shimcache.bin", "Native Windows/SRUDB.dat", "System Information/BAM DAM Inventory.csv"),
        "persistence": ("System Information/Services.csv", "System Information/Scheduled Tasks.json", "System Information/Startup Entries.csv", "System Information/WMI Event Filters.csv"),
        "log_configuration": ("System Information/Event Log Coverage.csv",),
        "user_activity_metadata": ("System Information/Recent Link Inventory.csv", "System Information/Automatic JumpList Inventory.csv", "System Information/Custom JumpList Inventory.csv", "System Information/UserAssist Inventory.csv"),
        "filesystem_metadata": ("System Information/Temp Inventory.csv", "System Information/Machine Startup Inventory.csv"),
        "web_logs": ("System Information/IIS Log Inventory.csv",),
        "defender": ("Event Viewer/Microsoft-Windows-Windows Defender_Operational.evtx",),
    },
    "Linux": {
        "volatile_processes": ("system/processes.jsonl", "system/process-cpu.jsonl"),
        "network_connections": ("network/proc-tcp.txt", "network/proc-tcp6.txt", "network/proc-udp.txt", "network/proc-udp6.txt", "network/socket-owners.jsonl"),
        "authentication": ("logs/classic/auth.log.tail", "logs/classic/secure.tail", "logs/journal.jsonl", "logs/journal.txt"),
        "audit": ("logs/classic/audit_audit.log.tail",),
        "system_logs": ("logs/classic/syslog.tail", "logs/classic/messages.tail", "logs/journal.jsonl", "logs/journal.txt"),
        "persistence": ("persistence/system-files.jsonl",),
        "identity": ("system/local-accounts.jsonl",),
        "sessions": ("logs/failed-logins.txt",),
        "web_logs": ("logs/web/nginx_access.log.tail", "logs/web/nginx_error.log.tail", "logs/web/apache2_access.log.tail", "logs/web/apache2_error.log.tail", "logs/web/httpd_access_log.tail", "logs/web/httpd_error_log.tail"),
        "software": ("software/dpkg.tsv", "software/rpm.tsv"),
        "filesystem_metadata": ("filesystem/tmp.jsonl", "filesystem/var-tmp.jsonl", "filesystem/dev-shm.jsonl"),
        "containers": ("enterprise/docker-containers.jsonl", "enterprise/podman-containers.jsonl", "enterprise/containerd-namespaces.jsonl", "enterprise/kubelet-pods.jsonl", "enterprise/crio-runtime.jsonl"),
        "enterprise_applications": ("enterprise/nginx-config.jsonl", "enterprise/apache-config.jsonl", "enterprise/postgresql-config.jsonl", "enterprise/mysql-config.jsonl", "logs/apps/"),
    },
}
STATES = {"Collected", "NoData", "Skipped", "Unavailable", "Partial", "Failed", "Metadata"}
GUIDANCE = {
    "not_recorded": "Check collector version, profile and source applicability; obtain an authorized additional acquisition if relevant.",
    "unavailable": "Check platform, access rights and source availability. Do not equate this outcome with absence.",
    "skipped": "Review selected profile and explicit opt-ins. Enable only if authorized and necessary.",
    "failed": "Inspect local acquisition status and retry the authorized source if appropriate.",
    "partial": "Inspect local limits, cancellation and source mutation; preserve the partial evidence.",
    "no_data": "No data reported by this collector; confirm source and time window independently.",
    "not_parsed": "Raw sealed evidence needs a supported decoder or manual review.",
    "parser_limited": "Review parser limits, record omissions and time semantics.",
    "parsed": "Selected records interpreted; source completeness and absence of compromise are not established.",
    "unknown": "Review inconsistent or unsupported collection outcomes.",
}

def assess(platform, manifest, states, timeline, inventories, exported, omitted, label, artifact_ids):
    """Return bounded family/source states without leaking arbitrary source strings."""
    names = set(manifest) | set(states)
    def row(name):
        state = states.get(name, {}).get("Status")
        state = state if state in STATES else None
        sealed = name in manifest
        t = timeline.get(name, {})
        inv = inventories.get(name, {})
        records = exported.get(name, 0) + inv.get("records_exported", 0)
        if state in {"Unavailable", "Skipped", "Failed", "Partial", "NoData"}:
            disposition = state.lower() if state != "NoData" else "no_data"
        elif not sealed:
            disposition = "not_recorded" if state is None else "unknown"
        elif t.get("status") == "limited" or inv.get("status") == "limited" or omitted.get(name, 0):
            disposition = "parser_limited"
        elif records:
            disposition = "parsed"
        else:
            disposition = "not_parsed"
        return {"source": label(name), "artifact_id": artifact_ids.get(name),
                "sealed": sealed, "collection_status": state or "Unknown",
                "disposition": disposition, "records_exported": records}
    families = []
    for family, selectors in MATRIX.get(platform, {}).items():
        rows = []
        for selector in selectors:
            matches = sorted(n for n in names if n.startswith(selector)) if selector.endswith("/") else [selector]
            if not matches:
                rows.append(row(selector))
            else:
                rows.extend(row(n) for n in matches[:64])
                if len(matches) > 64:
                    rows.append({"source": selector, "artifact_id": None, "sealed": False, "collection_status": "Unknown",
                                 "disposition": "parser_limited", "records_exported": 0, "source_list_truncated": True})
        counts = Counter(r["disposition"] for r in rows)
        families.append({"family": family, "sources": rows, "outcomes": dict(counts),
                         "has_interpreted_records": any(r["records_exported"] > 0 for r in rows),
                         "review_required": any(r["disposition"] != "parsed" for r in rows)})
    return {"schema": SCHEMA, "platform": platform, "families": families, "guidance": GUIDANCE,
            "notice": "Representative source matrix, not a coverage percentage. Alternatives depend on platform, deployment and profile. Unavailable, skipped, empty or unparsed evidence is not absence of compromise."}

def locator(name, kind=None):
    if name.startswith("Native Windows/Prefetch/"): return "one_based_decoded_scca_offset"
    if name in {"Native Windows/Amcache.hve"}: return "one_based_byte_offset"
    if name == "Native Windows/Shimcache.bin": return "registry_value_logical_offset"
    if name == "Native Windows/SRUDB.dat": return "ese_table_logical_row"
    if name.lower().endswith(".evtx"): return "evtx_record_ordinal"
    if name.lower().endswith(".csv"): return "csv_logical_record"
    if name == "System Information/Scheduled Tasks.json": return "json_array_ordinal"
    if name.endswith(".gz"): return "decompressed_line_ordinal"
    return "one_based_line_ordinal"

OBSERVATION_BASES = {"unresolved_source", "collector_end_observation", "collector_observation"}
