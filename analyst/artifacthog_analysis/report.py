"""Generate offline HTML, CSV and JSON reports from verified evidence."""
import argparse
import collections
import csv
import html
import hashlib
import json
import os
from .evidence import Evidence, safe_output
from .timeline import build_timeline
from .report_locale import LANGUAGES, languages, wording, warning_rows

def cell(value):
    text = "" if value is None else str(value)
    # Neutralize spreadsheet formulas, including leading whitespace/control characters.
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text

def exclusive(path):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8", newline="")

def csv_table(path, headers, rows):
    with exclusive(path) as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        for row in rows:
            writer.writerow([cell(value) for value in row])

def event_row(event):
    return [event["id"], event["timestamp"], event["time_basis"], event["type"],
            event["source"]["artifact"], event["source"]["record"], event["source"]["sha256"],
            json.dumps(event["fields"], ensure_ascii=True, sort_keys=True)]

def html_table(headers, rows):
    def tr(row, tag):
        return "<tr>" + "".join(f"<{tag}>{html.escape(str(x), quote=True)}</{tag}>" for x in row) + "</tr>"
    return "<table><thead>" + tr(headers,"th") + "</thead><tbody>" + "".join(tr(r,"td") for r in rows) + "</tbody></table>"

def write_inventory(root,names):
    with exclusive(root/"SHA256SUMS") as f:
        for name in sorted(names):
            with (root/name).open("rb") as source:
                checksum=hashlib.file_digest(source,"sha256").hexdigest()
            f.write(f"{checksum}  {name}\n")

def write_variants(output,language,files,writer):
    variants=languages(language)  # Reject bad language before creating anything.
    output.mkdir(mode=0o700)
    if language!="both":
        return writer(output,language)
    result=None
    for lang in variants:
        dest=output/lang;dest.mkdir(mode=0o700)
        result=writer(dest,lang)
    # Root inventory is written last, including both child inventories.
    write_inventory(output,[f"{lang}/{name}" for lang in variants for name in (*files,"SHA256SUMS")])
    return {**result,"report_language":"both","languages":list(variants)}

def render_html(timeline, summary, language="en"):
    def t(value,**kw):return wording(language,value,**kw)
    def esc(value):return html.escape(str(value),quote=True)
    def tbl(headers,rows):return html_table([t(x) for x in headers],rows)
    def section(value,**kw):return "<h2>"+esc(t(value,**kw))+"</h2>"
    shown=timeline["events"][:1000]
    def event_display(event):
        row=event_row(event);row[2]=t(row[2]);row[3]=t(row[3]);return row
    facts=[("Platform",timeline["platform"]),("Events",summary["events"]),("Candidate correlations",summary["correlations"]),
           ("Parsed subset limited",t(str(timeline["analysis_limited"]).lower())),("Collection limited",t(str(timeline["collection_limited"]).lower()))]
    provenance=[("Evidence SHA-256",timeline["evidence_sha256"]),("External digest compared",t(str(timeline["digest_compared"]).lower())),
                ("Status validated",t(str(timeline["status_validated"]).lower()))]
    return (f'<!doctype html><html lang="{language}"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
        '<meta name="viewport" content="width=device-width,initial-scale=1"><title>'+esc(t("ArtifactHog forensic report"))+'</title>'
        '<style>body{font:16px system-ui;margin:2rem;color:#17233a;background:#f8fafc}table{border-collapse:collapse;width:100%;font-size:13px;background:white}td,th{border:1px solid #d6dde4;padding:.5rem;text-align:left;overflow-wrap:anywhere;max-width:28rem}th{background:#e5edf5}code{overflow-wrap:anywhere}h2{margin-top:2rem}</style></head><body>'
        '<h1>'+esc(t("ArtifactHog — forensic report"))+'</h1><p>'+esc(t("Verified internal consistency is not proof of authenticity or absence of compromise. Correlations are candidates, not attribution."))+'</p>'
        +'<p>'+' | '.join(esc(t(k))+": "+esc(v) for k,v in facts)+'</p>'
        +'<p>'+' | '.join(esc(t(k))+": "+esc(v) for k,v in provenance)+'</p>'
        +section("Event counts")+tbl(["Type","Count"],[(t(k),v) for k,v in sorted(summary["event_types"].items())])
        +section("Collection outcomes")+tbl(["Status","Count"],[(t(k),v) for k,v in sorted(timeline["outcomes"].items())])
        +section("Parser coverage")+tbl(["Artifact","Status","Events"],[(name,t(v["status"]),v["events"]) for name,v in sorted(timeline["coverage"].items())])
        +section("Analysis limitations")+tbl(["Artifact","Reason"],[(x.get("artifact",""),t(x["reason"])) for x in timeline["warnings"]])
        +section("Timeline ({shown} of {total} events)",shown=len(shown),total=summary["events"])+"<p>"+esc(t("Complete event and correlation data are in the CSV and JSON exports."))+"</p>"
        +tbl(["ID","UTC","Time basis","Type","Artifact","Record","SHA-256","Fields"],map(event_display,shown))
        +'</body></html>')

REPORT_FILES=("correlations.csv","events.csv","report.html","report.json")

def write_report(timeline,path,evidence_path,language="en"):
    output=safe_output(path,evidence_path)
    base={"schema":"artifacthog.report/1","events":len(timeline["events"]),
          "correlations":len(timeline["correlations"]),
          "event_types":dict(collections.Counter(e["type"] for e in timeline["events"])),
          "platform":timeline["platform"],"warnings":len(timeline["warnings"]),
          "analysis_version":timeline["analysis_version"],"analysis_limited":timeline["analysis_limited"],"collection_limited":timeline["collection_limited"],
          "evidence_sha256":timeline["evidence_sha256"],"digest_compared":timeline["digest_compared"],"status_validated":timeline["status_validated"]}
    def variant(dest,lang):
        summary={**base,"report_language":lang}
        # Canonical timeline is unchanged. Human-readable translations are separate.
        display={"warnings":warning_rows(timeline["warnings"],lang),
                 "event_types":{k:wording(lang,k) for k in base["event_types"]},
                 "outcomes":{k:wording(lang,k) for k in timeline["outcomes"]}}
        with exclusive(dest/"report.json") as f:
            json.dump({"summary":summary,"timeline":timeline,"display":display},f,ensure_ascii=True,indent=2);f.write("\n")
        csv_table(dest/"events.csv",["id","timestamp_utc","time_basis","type","artifact","record","sha256","fields_json"],map(event_row,timeline["events"]))
        csv_table(dest/"correlations.csv",["from","to","type","confidence","limitation"],
                  ([c[k] for k in ("from","to","type","confidence")]+[wording(lang,c["limitation"])] for c in timeline["correlations"]))
        with exclusive(dest/"report.html") as f:f.write(render_html(timeline,summary,lang))
        write_inventory(dest,REPORT_FILES)
        return summary
    return write_variants(output,language,REPORT_FILES,variant)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence");p.add_argument("--verifier",required=True)
    p.add_argument("--sha256");p.add_argument("--output",required=True);p.add_argument("--language",choices=LANGUAGES,default="en")
    a=p.parse_args(argv)
    try:
        safe_output(a.output,a.evidence)
        with Evidence(a.evidence,a.verifier,a.sha256) as evidence:
            timeline=build_timeline(evidence)
        summary=write_report(timeline,a.output,a.evidence,a.language)
        print(f"Report: {summary['events']} events, {summary['correlations']} candidate correlations")
    except (ValueError,OSError) as exc:
        p.exit(1,f"Report failed: {exc}; inspect or remove any incomplete output folder.\n")
    return 2 if summary["analysis_limited"] or summary["collection_limited"] else 0
if __name__=="__main__":
    raise SystemExit(main())
