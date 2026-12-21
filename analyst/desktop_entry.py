"""Entry point for the standalone analyst desktop and selected CLI commands."""
import sys
import argparse
import time
from pathlib import Path
from artifacthog_analysis import __version__, gui, casework, integrations, evtx, linux_replay, artifact_catalog, ai_export, enterprise, native_windows, chronoforge_bridge, ai_review, adaptive_ir, multihost, governance
from artifacthog_analysis.gui_backend import Workspace

def self_test(args):
    """Native smoke: real verified import, UI construction and bilingual export."""
    parser = argparse.ArgumentParser(description="Synthetic native desktop smoke test")
    for option in ("db", "evidence", "verifier", "sha256", "output"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--expect-evtx", action="store_true")
    a = parser.parse_args(args)
    ws = Workspace.create(a.db, "SYNTHETIC-DESKTOP")
    imported, summary = ws.import_evidence("synthetic", a.evidence, a.verifier, a.sha256)
    if not imported["digest_compared"] or summary["hosts"] != 1 or not imported["event_count"]:
        raise RuntimeError("verified import failed")
    if a.expect_evtx and not any(e["fields"]["event_id"] == 731 for e in ws.events(event_type="windows_event")["events"]):
        raise RuntimeError("verified frozen EVTX import failed")
    root = gui.tk.Tk()
    try:
        desktop = gui.Desktop(root, str(Path(a.db).absolute()))
        deadline = time.monotonic() + 30
        while desktop.busy and time.monotonic() < deadline:
            root.update()
            time.sleep(.02)
        root.update()
        if desktop.busy or len(desktop.tabs.tabs()) != 7 or desktop.metrics["hosts"].get() != "1":
            raise RuntimeError("native desktop did not initialize")
        desktop.tabs.select(6)
        if not desktop.artifact_table.frame.winfo_exists():raise RuntimeError("artifact browser missing")
        catalog=artifact_catalog.load_inventory(a.evidence,a.verifier,a.sha256)
        if not catalog["artifacts"] or not catalog["digest_compared"]:raise RuntimeError("artifact catalog failed")
        desktop.catalog_rows=catalog["artifacts"];desktop.filter_artifacts()
        if not desktop.artifact_table.rows:raise RuntimeError("artifact browser failed")
        desktop.tabs.select(1)
        desktop.search()
        deadline = time.monotonic() + 30
        while desktop.busy and time.monotonic() < deadline:
            root.update()
            time.sleep(.02)
        if desktop.busy or not desktop.events.rows:
            raise RuntimeError("native event view failed")
        result = ws.report(a.output, "both")
        if result["report_language"] != "both" or not (Path(a.output) / "SHA256SUMS").is_file():
            raise RuntimeError("bilingual desktop report failed")
    finally:
        root.destroy()
    print("Native desktop: verified import, seven tabs, event query and bilingual report passed.")
    return 0

def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--version"]:
        print(__version__)
        return 0
    if args == ["--help"]:
        print("ArtifactHog Desktop " + __version__ + "\nRun without arguments for GUI; --db PATH opens a trusted case.\n"
              "casework --help | integrations --help | linux-replay --help | catalog --help | ai-export --help | enterprise --help | native-windows --help | chronoforge-export --help | chronoforge-review --help | ai-review --help | adaptive-ir --help | multihost --help | governance --help | --version")
        return 0
    # Called only by the verified EVTX parser subprocess on a temporary member.
    if args and args[0] == "--internal-evtx-worker":
        return evtx.main(args[1:])
    if args and args[0] == "--self-test":
        return self_test(args[1:])
    if args and args[0] == "casework":
        return casework.main(args[1:])
    if args and args[0] == "integrations":
        return integrations.main(args[1:])
    if args and args[0] == "linux-replay":
        return linux_replay.main(args[1:])
    if args and args[0] == "catalog":
        return artifact_catalog.main(args[1:])
    if args and args[0] == "ai-export":
        return ai_export.main(args[1:])
    if args and args[0] == "enterprise":
        return enterprise.main(args[1:])
    if args and args[0] == "native-windows": return native_windows.main(args[1:])
    if args and args[0] == "chronoforge-export": return chronoforge_bridge.main(args[1:])
    if args and args[0] == "chronoforge-review": return chronoforge_bridge.review_main(args[1:])
    if args and args[0] == "ai-review": return ai_review.main(args[1:])
    if args and args[0] == "adaptive-ir": return adaptive_ir.main(args[1:])
    if args and args[0] == "multihost": return multihost.main(args[1:])
    if args and args[0] == "governance": return governance.main(args[1:])
    return gui.main(args)

if __name__ == "__main__":
    raise SystemExit(main())
