"""Bounded read-only Microsoft log pivots; fixed queries, no evidence upload."""
import re
from .integrations import (RemoteFailure, request_json, indicator, time_range,
                           MAX_INDICATORS)
from .timeline import timestamp

MAX_ROWS = 500
# Fixed public-cloud API routes and table/column allowlists. No arbitrary KQL.
TEMPLATES = {
    "sentinel": {
        "CommonSecurityLog": ("ip", "TimeGenerated", ("SourceIP", "DestinationIP")),
        "SigninLogs": ("ip", "TimeGenerated", ("IPAddress",)),
    },
    "defender": {
        "DeviceNetworkEvents": ("ip", "Timestamp", ("LocalIP", "RemoteIP")),
        "DeviceFileEvents": ("sha256", "Timestamp", ("SHA256",)),
        "DeviceProcessEvents": ("sha256", "Timestamp", ("SHA256",)),
    },
}
DEFAULTS = {"sentinel": "CommonSecurityLog", "defender": "DeviceNetworkEvents"}
TOKENS = {"sentinel": "ARTIFACTHOG_SENTINEL_TOKEN", "defender": "ARTIFACTHOG_DEFENDER_TOKEN"}
UUID = re.compile(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}")

def endpoint(provider, workspace=None):
    if provider == "sentinel" and isinstance(workspace, str) and UUID.fullmatch(workspace):
        return "https://api.loganalytics.azure.com/v1/workspaces/" + workspace.lower() + "/query"
    if provider == "defender" and workspace is None:
        return "https://graph.microsoft.com/v1.0/security/runHuntingQuery"
    raise ValueError("invalid Microsoft provider or workspace")

def prepare(provider, table, items, start, end, limit, allow_private=False):
    if provider not in TEMPLATES or table not in TEMPLATES[provider]:
        raise ValueError("unsupported fixed table")
    kind, clock, fields = TEMPLATES[provider][table]
    if not 1 <= len(items) <= MAX_INDICATORS or type(limit) is not int or not 1 <= limit <= MAX_ROWS:
        raise ValueError("indicator or row limit exceeded")
    values = set()
    for k, v in items:
        if k != kind:
            raise ValueError("indicator type does not match table")
        values.add(indicator(k + ":" + v, allow_private)[1])
    start, end = time_range(start, end)
    # Strictly canonical IP/hex values and UTC timestamps cannot inject KQL.
    literals = ", ".join('"' + v + '"' for v in sorted(values))
    filters = " or ".join(f"{f} in~ ({literals})" for f in fields)
    query = (f"{table} | where {clock} >= datetime({start}) and {clock} < datetime({end})"
             f" | where ({filters}) | project {clock}, " + ", ".join(fields)
             + f" | order by {clock} asc | take {limit}")
    return query, start, end, kind, clock, fields, values

def unpack(provider, obj, clock, fields):
    """Validate metadata and shape, including partial Azure Monitor responses."""
    if not isinstance(obj, dict):
        raise RemoteFailure(200, "invalid_schema")
    names = (clock, *fields)
    partial = bool(obj.get("error")) or bool(obj.get("@odata.nextLink"))
    if provider == "sentinel":
        tables = obj.get("tables")
        if not isinstance(tables, list) or len(tables) != 1 or not isinstance(tables[0], dict):
            raise RemoteFailure(200, "invalid_schema")
        table = tables[0]
        if table.get("name") != "PrimaryResult":
            raise RemoteFailure(200, "invalid_schema")
        columns, raw = table.get("columns"), table.get("rows")
    else:
        columns, raw = obj.get("schema"), obj.get("results")
    if not isinstance(columns, list) or not isinstance(raw, list):
        raise RemoteFailure(200, "invalid_schema")
    if any(not isinstance(c, dict) or not isinstance(c.get("name"), str)
           or not isinstance(c.get("type"), str) for c in columns):
        raise RemoteFailure(200, "invalid_schema")
    column_names = [c["name"] for c in columns]
    if len(column_names) != len(names) or set(column_names) != set(names):
        raise RemoteFailure(200, "invalid_schema")
    for col in columns:
        if col["type"].lower() != ("datetime" if col["name"] == clock else "string"):
            raise RemoteFailure(200, "invalid_schema")
    return raw, column_names, partial

def lookup(provider, table, items, start, end, limit, token, *, workspace=None,
           allow_private=False, transport=request_json):
    url = endpoint(provider, workspace)
    query, start, end, kind, clock, fields, values = prepare(
        provider, table, items, start, end, limit, allow_private)
    body = {"query": query}
    if provider == "sentinel":
        body["timespan"] = start + "/" + end
    base = {"table": table, "start": start, "end": end, "query": query}
    try:
        obj, digest = transport(url, {"Authorization": "Bearer " + token}, body)
        rows, names, partial = unpack(provider, obj, clock, fields)
        events = []
        omitted = max(0, len(rows) - limit)
        for index, row in enumerate(rows[:limit], 1):
            if provider == "sentinel":
                row = dict(zip(names, row)) if isinstance(row, list) and len(row) == len(names) else None
            if not isinstance(row, dict):
                omitted += 1
                continue
            ts = timestamp(row.get(clock))
            matches = []
            for field in fields:
                raw = row.get(field)
                if not isinstance(raw, str):
                    continue
                try:
                    value = indicator(kind + ":" + raw, allow_private)[1]
                except ValueError:
                    continue
                if value in values:
                    matches.append({"kind": kind, "indicator": value, "field": field})
            if ts is None or not start <= ts < end or not matches:
                omitted += 1
                continue
            # Deliberately omit other IPs, user/device details and all unexpected fields.
            events.append({"timestamp": ts, "source_row": index, "matched_indicators": matches})
        partial = partial or omitted > 0 or len(rows) >= limit
        return {**base, "status": "partial" if partial else "complete", "events": events,
                "remote_row_count": len(rows), "omitted": omitted, "response_sha256": digest}, partial
    except RemoteFailure as error:
        return {**base, "status": error.reason, "http_status": error.status, "events": []}, True
