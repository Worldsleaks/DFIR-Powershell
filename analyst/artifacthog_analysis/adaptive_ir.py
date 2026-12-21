"""Offline, operator-selected follow-up acquisition planning. Never executes collection."""
import argparse
from collections import Counter
import json
import re

from . import __version__
from .ai_export import SCHEMA as EXPORT_SCHEMA, write_json
from .derivatives import AID, Derivatives, seal
from .evidence import HEX, safe_output, strict_json
from .evidence_quality import MATRIX, SCHEMA as QUALITY_SCHEMA, STATES, GUIDANCE
from .report import exclusive

SCHEMA = "artifacthog.adaptive_ir/1"
MAX_METADATA = 32 * 1024**2
# The order expresses investigative relevance, not likelihood or threat severity.
BASE = ("volatile_processes", "network_connections", "authentication", "persistence")
SCENARIOS = {
    "general": (),
    "cryptomining": BASE + ("filesystem_metadata", "process_execution", "execution_metadata", "audit", "containers", "software"),
    "ssh-intrusion": ("authentication", "sessions", "identity", "audit", "persistence", "volatile_processes", "network_connections", "filesystem_metadata"),
    "ransomware": ("process_execution", "execution_metadata", "filesystem_metadata", "audit", "persistence", "network_connections", "authentication", "defender", "user_activity_metadata", "system_logs"),
    "web-compromise": ("web_logs", "enterprise_applications", "filesystem_metadata", "process_execution", "volatile_processes", "network_connections", "authentication", "audit", "persistence"),
    "container-incident": ("containers", "enterprise_applications", "volatile_processes", "network_connections", "audit", "filesystem_metadata", "persistence", "system_logs"),
    "lateral-movement": ("authentication", "sessions", "network_connections", "process_execution", "audit", "identity", "persistence", "volatile_processes"),
    "data-exfiltration": ("network_connections", "authentication", "sessions", "audit", "web_logs", "filesystem_metadata", "enterprise_applications", "user_activity_metadata"),
    "insider-threat": ("authentication", "sessions", "identity", "user_activity_metadata", "audit", "filesystem_metadata", "process_execution", "network_connections"),
    "custom": (),
}
# Each action deliberately separates collection from interpretation.
ACTIONS = {
    "not_recorded": ("review_scope", "Check collector version, source applicability and authorization before a complementary acquisition.", "Comprueba versión, aplicabilidad y autorización antes de una recogida complementaria."),
    "unknown": ("review_scope", "Resolve inconsistent acquisition metadata before relying on this source.", "Resuelve las incoherencias de recogida antes de confiar en esta fuente."),
    "unavailable": ("check_applicability", "Check whether the source exists and is accessible; request additional evidence only if relevant.", "Comprueba existencia y acceso; solicita evidencia adicional solo si procede."),
    "skipped": ("review_opt_in", "Review profile and explicit opt-ins; collect only if necessary and authorized.", "Revisa perfil y opciones explícitas; recoge solo si es necesario y autorizado."),
    "failed": ("review_retry", "Review acquisition failure locally; consider an authorized retry.", "Revisa el fallo localmente; valora repetir la captura con autorización."),
    "partial": ("preserve_and_review_retry", "Preserve the partial source; inspect resource limits and confirm whether a bounded retry is needed.", "Conserva la fuente parcial; comprueba límites y si hace falta una nueva captura acotada."),
    "no_data": ("review_window", "Verify retention, applicability and time window; empty collection does not exclude activity.", "Verifica retención, aplicabilidad y ventana; una fuente vacía no excluye actividad."),
    "not_parsed": ("decode_existing", "Review the already sealed bytes with a supported decoder or manually; no recollection implied.", "Revisa los bytes ya sellados con un decodificador compatible o manualmente; no implica volver a recoger."),
    "parser_limited": ("review_parser_scope", "Review parser limits, clock semantics or source enumeration bounds before seeking more evidence.", "Revisa límites del parser, relojes o enumeración antes de solicitar más evidencia."),
    "matrix_not_recorded": ("review_matrix_version", "This family is not described by the input matrix; inspect the original inventory rather than infer a missing source.", "Esta familia no figura en la matriz; revisa el inventario original sin inferir que falte la fuente."),
}
PLATFORM_NOTES = {
    "Windows": {"web_logs": "IIS inventory is metadata only; HTTP content requires a separately authorized source.", "containers": "Container-runtime evidence is outside the Windows collector's supported scope."},
    "Linux": {"web_logs": "Web log content requires explicit web opt-in and applicable server paths.", "enterprise_applications": "Application log content requires explicit application-log opt-in."},
}

GROUPS = {
    "Linux": {"filesystem_metadata": "filesystem", "sessions": "sessions", "authentication": "sessions",
              "web_logs": "web", "enterprise_applications": "applications", "containers": "applications"},
    "Windows": {"filesystem_metadata": "filesystem", "authentication": "sessions", "process_execution": "execution",
                "execution_metadata": "execution", "user_activity_metadata": "execution", "web_logs": "web"},
}
OPT_INS = {
    "Linux": {"web_logs": ["include-web-logs"], "enterprise_applications": ["include-app-logs"],
              "volatile_processes": ["include-command-lines"], "network_connections": ["include-socket-owners"]},
    "Windows": {"process_execution": ["IncludePrefetchFiles"], "execution_metadata": ["IncludeNativeExecutionFiles"],
                "user_activity_metadata": ["IncludeUserArtifactMetadata"], "volatile_processes": ["IncludeCommandLines"]},
}
ACQUISITION_REVIEW = {"not_recorded", "skipped", "failed", "partial", "unavailable"}

def metadata(bundle, name, schema, export_id=None):
    item = strict_json(bundle.read(name, MAX_METADATA))
    if not isinstance(item, dict) or item.get("schema") != schema or (export_id is not None and item.get("export_id") != export_id):
        raise ValueError("invalid or cross-export metadata: " + name)
    return item

def count(value):
    if type(value) is not int or not 0 <= value <= 10**8:
        raise ValueError("invalid record count")
    return value

def select_families(platform, scenario, families):
    if scenario not in SCENARIOS:
        raise ValueError("unknown scenario")
    known = MATRIX[platform]
    if scenario == "custom":
        if not families or len(families) != len(set(families)) or any(f not in known for f in families):
            raise ValueError("custom scenario requires unique platform-supported families")
        return tuple(families)
    if families:
        raise ValueError("families require custom scenario")
    return tuple(known) if scenario == "general" else tuple(f for f in SCENARIOS[scenario] if f in known)

def assess_bundle(bundle, scenario="general", families=()):
    """Validate acquisition metadata and return a review-only plan without writing."""
    if any("/" in name for name in bundle.members):
        raise ValueError("select a single acquisition AI-ready folder, not a multi-host bundle")
    context = metadata(bundle, "00_case_context.json", EXPORT_SCHEMA)
    eid = context.get("export_id")
    platform = context.get("platform")
    if not isinstance(eid, str) or not re.fullmatch(r"[a-f0-9]{24}", eid) or platform not in MATRIX:
        raise ValueError("invalid acquisition identity")
    if context.get("privacy") != "within-export pseudonyms (not guaranteed anonymous)":
        raise ValueError("only default pseudonymized exports accepted")
    for key in ("evidence_sha256", "manifest_sha256"):
        if not isinstance(context.get(key), str) or not HEX.fullmatch(context[key]):
            raise ValueError("invalid source digest")
    if type(context.get("external_digest_compared")) is not bool:
        raise ValueError("invalid verification status")
    selection = select_families(platform, scenario, tuple(families))
    coverage = metadata(bundle, "01_collection_coverage.json", EXPORT_SCHEMA, eid)
    catalog = metadata(bundle, "02_artifact_index.json", EXPORT_SCHEMA, eid)
    quality = metadata(bundle, "03_evidence_gaps.json", QUALITY_SCHEMA, eid)
    if quality.get("platform") != platform or type(coverage.get("limited")) is not bool:
        raise ValueError("invalid source platform or coverage")
    entries = catalog.get("artifacts")
    rows = coverage.get("rows")
    groups = quality.get("families")
    if not all(isinstance(v, list) and len(v) <= 20000 for v in (entries, rows, groups)):
        raise ValueError("invalid metadata inventory")
    index = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("invalid artifact index")
        aid, sha = entry.get("artifact_id"), entry.get("sha256")
        if not isinstance(aid, str) or not AID.fullmatch(aid) or aid in index or not isinstance(sha, str) or not HEX.fullmatch(sha):
            raise ValueError("invalid artifact identity")
        index[aid] = entry
    by_name = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str) or row["name"] in by_name:
            raise ValueError("invalid or duplicate coverage row")
        by_name[row["name"]] = row
    assessed = {}
    for group in groups:
        if not isinstance(group, dict) or group.get("family") not in MATRIX[platform] or group["family"] in assessed:
            raise ValueError("invalid or duplicate evidence family")
        name = group["family"]
        sources = group.get("sources")
        if not isinstance(sources, list) or not 1 <= len(sources) <= 600:
            raise ValueError("invalid family source matrix")
        verified = []
        seen = set()
        for row in sources:
            if not isinstance(row, dict):
                raise ValueError("invalid matrix source")
            disposition, aid, label = row.get("disposition"), row.get("artifact_id"), row.get("source")
            if disposition not in GUIDANCE or not isinstance(label, str) or not label or len(label) > 1024 or label in seen:
                raise ValueError("invalid or duplicate matrix source")
            seen.add(label)
            sealed = row.get("sealed")
            records = count(row.get("records_exported"))
            status = row.get("collection_status")
            if type(sealed) is not bool or status not in STATES | {"Unknown"} or sealed != (aid is not None):
                raise ValueError("inconsistent sealed status")
            if sealed:
                if not isinstance(aid, str) or aid not in index:
                    raise ValueError("unknown matrix artifact")
                entry = index[aid]
                if entry.get("name") != label or entry.get("collection_status") != (status if status != "Unknown" else "Metadata"):
                    raise ValueError("matrix artifact mismatch")
                timeline, inventory = entry.get("timeline"), entry.get("inventory")
                if not isinstance(timeline, dict) or not isinstance(inventory, dict):
                    raise ValueError("invalid parser metadata")
                if records != count(timeline.get("exported", 0)) + count(inventory.get("records_exported", 0)):
                    raise ValueError("matrix record mismatch")
            elif records:
                raise ValueError("unsealed source cannot contain exported records")
            # Cross-check available acquisition states; allow explicit enumeration-limit markers.
            cov = by_name.get(label)
            marker = row.get("source_list_truncated") is True
            if marker:
                if sealed or status != "Unknown" or disposition != "parser_limited":
                    raise ValueError("invalid source enumeration marker")
            else:
                if cov is not None and (cov.get("artifact_id") != aid or cov.get("sealed") != sealed or cov.get("collection_status") != status):
                    raise ValueError("matrix/coverage mismatch")
                if cov is None and status != "Unknown":
                    raise ValueError("unrecorded collection status")
                if status in {"Unavailable", "Skipped", "Failed", "Partial", "NoData"}:
                    actual = "no_data" if status == "NoData" else status.lower()
                elif not sealed:
                    actual = "not_recorded" if status == "Unknown" else "unknown"
                elif timeline.get("status") == "limited" or inventory.get("status") == "limited" or count(timeline.get("export_omitted", 0)):
                    actual = "parser_limited"
                else:
                    actual = "parsed" if records else "not_parsed"
                if disposition != actual:
                    raise ValueError("inconsistent source disposition")
            # Only copy reviewed static source labels or the export's opaque token.
            safe_label = label if label in MATRIX[platform][name] or re.fullmatch(r"artifact-[a-f0-9]{20}", label) else None
            verified.append((disposition, aid, records, safe_label))
        outcomes = dict(Counter(v[0] for v in verified))
        if group.get("outcomes") != outcomes or group.get("has_interpreted_records") is not any(v[2] > 0 for v in verified) or group.get("review_required") is not any(v[0] != "parsed" for v in verified):
            raise ValueError("inconsistent evidence family summary")
        assessed[name] = verified
    actions = []
    summary = []
    for family in selection:
        values = assessed.get(family, [("matrix_not_recorded", None, 0, None)])
        outcomes = dict(Counter(v[0] for v in values))
        alternate = "parsed" in outcomes
        summary.append({"family": family, "outcomes": outcomes, "parsed_alternative": alternate})
        for disposition, n in sorted(outcomes.items()):
            if disposition == "parsed":
                continue
            kind, en, es = ACTIONS[disposition]
            refs = sorted({aid for state, aid, _, _label in values if state == disposition and aid})
            # A parsed alternative is not necessarily equivalent in coverage or semantics.
            priority = "review" if alternate or disposition in {"unavailable", "no_data", "matrix_not_recorded"} else "focused_review"
            actions.append({"family": family, "disposition": disposition, "action": kind,
                            "priority": priority, "sources": n, "parsed_alternative": alternate,
                            "references": [{"artifact_id": aid, "sha256": index[aid]["sha256"]} for aid in refs[:20]],
                            "references_omitted": max(0, len(refs)-20),
                            "source_labels": sorted({label for state, _, _, label in values if state == disposition and label})[:20],
                            "guidance_en": en, "guidance_es": es})
    profile = scenario if scenario not in {"custom", "container-incident"} else "general"
    if scenario == "container-incident" and platform == "Linux":
        profile = scenario
    # These are explicit review candidates, never a command or approval. A
    # decoder-only gap must not turn into a collection request.
    acquisition_gaps = {a["family"] for a in actions if a["disposition"] in ACQUISITION_REVIEW}
    candidates = [{"family": family, "artifact_group": GROUPS[platform].get(family),
                   "optional_flags_to_review": OPT_INS[platform].get(family, []),
                   "authorization_required": True} for family in selection if family in acquisition_gaps]
    result = {"schema": SCHEMA, "analysis_version": __version__, "platform": platform, "scenario": scenario,
              "export_id": eid, "derivative_inventory_sha256": bundle.sha, "evidence_sha256": context["evidence_sha256"],
              "manifest_sha256": context["manifest_sha256"], "original_external_digest_compared": context["external_digest_compared"],
              "input_reported_limited": coverage["limited"], "execution_authorized": False,
              "suggested_collector_profile": profile, "suggested_resource_profile": "standard",
              "explicit_opt_ins_preapproved": [], "complementary_collection_candidates": candidates, "families": summary, "actions": actions,
              "scope_notes": [PLATFORM_NOTES[platform][f] for f in selection if f in PLATFORM_NOTES[platform]]
                  + ([PLATFORM_NOTES["Windows"]["containers"]] if scenario == "container-incident" and platform == "Windows" else []),
              "notice": "Review-only plan, not a compromise verdict, completeness score or authorization. Selected sources may be non-equivalent. Hash verification establishes consistency, not authenticity. Preserve originals; authorize each follow-up separately."}
    return result

def plan(source, expected, output, scenario="general", families=()):
    bundle = Derivatives(source, expected)
    result = assess_bundle(bundle, scenario, families)
    platform, profile, actions = result["platform"], result["suggested_collector_profile"], result["actions"]
    target = safe_output(output, source)
    target.mkdir(mode=0o700)
    with exclusive(target / "INCOMPLETE") as f:
        f.write("Incomplete adaptive plan.\n")
    write_json(target / "adaptive_plan.json", result)
    for lang in ("en", "es"):
        with exclusive(target / ("PLAN_" + lang.upper() + ".md")) as f:
            if lang == "en":
                f.write("# Adaptive IR — review only\n\nNo acquisition or transfer is executed or authorized. Priority refers to evidence review, not threat severity. Parsed alternatives may have different coverage. Verify applicability and retain original evidence.\n\n")
            else:
                f.write("# Respuesta adaptativa — solo revisión\n\nNo se ejecuta ni autoriza recogida o transferencia. La prioridad se refiere a revisión de evidencia, no a gravedad. Las alternativas interpretadas pueden tener distinta cobertura. Verifica aplicabilidad y conserva la evidencia original.\n\n")
            f.write(f"Platform / Plataforma: {platform}\n\nScenario / Escenario: {scenario}\n\nProfile / Perfil: {profile} (Standard)\n\n")
            f.write(f"Input SHA256SUMS: `{bundle.sha}`\n\n")
            for action in actions:
                f.write(f"- **{action['family']} / {action['disposition']}** ({action['sources']}, {action['priority']}): {action['guidance_'+lang]}\n")
                if action["source_labels"]:
                    f.write("  - " + ", ".join("`"+label+"`" for label in action["source_labels"]) + "\n")
            f.write("\nSee / Consulta `adaptive_plan.json` for artifact IDs, SHA-256 and scope notes.\n")
    seal(target)
    return result

def main(argv=None):
    parser = argparse.ArgumentParser(description="Review-only adaptive incident response plan from a sealed single-acquisition AI export.")
    for name in ("input", "sha256", "output"):
        parser.add_argument("--"+name, required=True)
    parser.add_argument("--scenario", choices=tuple(SCENARIOS), default="general")
    parser.add_argument("--families", help="Comma-separated platform-supported families (custom only)")
    args = parser.parse_args(argv)
    try:
        result = plan(args.input, args.sha256, args.output, args.scenario, args.families.split(",") if args.families else ())
    except (ValueError, OSError, TypeError, KeyError) as exc:
        parser.exit(2, f"Adaptive IR: {exc}\n")
    print(json.dumps({"scenario": result["scenario"], "actions": len(result["actions"]), "execution_authorized": False}))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
