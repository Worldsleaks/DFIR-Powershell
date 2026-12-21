"""Generate complementary executive and technical case reports without external resources."""
from collections import Counter
import hashlib
import html
import json
from . import __version__
from .casework import case_summary, finding_rows, now
from .report import csv_table, exclusive, html_table

HTML_LIMIT=1000
FILES=("executive.html","technical.html","technical.json","findings.csv","correlations.csv","ioc_matches.csv","reviews.csv")
STYLE="body{font:16px system-ui;margin:2rem;color:#173047;background:#f8fafc;max-width:110rem}table{border-collapse:collapse;width:100%;font-size:13px;background:white}td,th{border:1px solid #d6dde4;padding:.5rem;text-align:left;overflow-wrap:anywhere;max-width:28rem}th{background:#e5edf5}h2{margin-top:2rem}code{overflow-wrap:anywhere}.warning{border-left:4px solid #af6800;padding:1rem;background:#fff4db}"

def page(title,body):
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            '<title>'+html.escape(title)+'</title><style>'+STYLE+'</style></head><body><h1>'+html.escape(title)+'</h1>'+body+'</body></html>')

def j(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"))

def executive(summary, findings, correlation):
    active=[f for f in findings if f["disposition"]!="dismissed"]
    severity=Counter(f["severity"] for f in active)
    review=Counter(f["disposition"] for f in findings)
    priorities=Counter((f["severity"],f["title"],f["recommendation"]) for f in active)
    order={"high":0,"medium":1,"low":2,"informational":3}
    rows=[(k[0],k[1],v,k[2]) for k,v in sorted(priorities.items(),key=lambda x:(order.get(x[0][0],99),x[0][1]))]
    a=summary["acquisitions"]
    gaps=[("Partial collection",sum(x["collection_limited"] for x in a)),
          ("Parser limitations",sum(x["analysis_limited"] for x in a)),
          ("Any detection/analysis limit",sum(x["limited"] for x in a)),
          ("No independent digest compared",sum(not x["digest_compared"] for x in a)),
          ("Status envelope not validated",sum(not x["status_validated"] for x in a)),
          ("Different analyst version",sum(x["analysis_version"]!=__version__ for x in a))]
    return page("ArtifactHog — executive case summary",
        '<p>Case: <b>'+html.escape(summary["case"]["case_id"])+'</b> | Report time (UTC): '+html.escape(now())+'</p>'
        '<p class="warning">Suggested investigative priorities are not incident severity or attribution. Automated matches are candidates; confirmed/dismissed states are analyst decisions. Zero matches cannot establish a clean environment.</p>'
        +html_table(["Scope","Count"],[("Operator-labelled hosts",summary["hosts"]),("Verified imports at ingestion",len(a)),("Normalized events",summary["counts"]["events"]),
            ("Cross-host shared-IP candidate links",sum(x["type"]=="shared_ip_observation" for x in correlation["links"])),("Cross-host registered file-hash leads",sum(x["type"]=="shared_registered_file_hash" for x in correlation["links"])),("Exact locally registered IOC matches",len(correlation["ioc_matches"]))])
        +'<h2>Findings by priority (excluding dismissed)</h2>'+html_table(["Priority","Count"],[(p,severity[p]) for p in ("high","medium","low","informational")])
        +'<h2>Analyst dispositions</h2>'+html_table(["Disposition","Count"],[(s,review[s]) for s in ("unreviewed","investigating","confirmed","dismissed")])
        +'<h2>Recommended investigation priorities</h2>'+html_table(["Priority","Finding type","Count","Recommended next step"],rows)
        +'<h2>Evidence coverage and constraints</h2>'+html_table(["Coverage consideration","Acquisitions"],gaps)
        +'<p>Limited result: '+str(correlation["limited"]).lower()+'. Review the technical report for source references, precise time bases, collection outcomes, IOC matches and limitations. Reverify original copies before escalation. No external service was queried.</p>')

def technical(summary,findings,correlation,reviews):
    sources=[(a["host_id"],a["platform"],a["evidence_sha256"],a["manifest_sha256"],a["analysis_version"],a["digest_compared"],a["collection_limited"],a["analysis_limited"],a["limited"],j(a["outcomes"]),j(a["coverage"]),j(a["detection_coverage"])) for a in summary["acquisitions"]]
    return page("ArtifactHog — technical case report",
        '<p>Case: <b>'+html.escape(summary["case"]["case_id"])+'</b> | Analysis version: '+html.escape(__version__)+'</p>'
        '<p class="warning">Derived local index; sources were verified at ingestion, not re-read by this report. Reverify the original evidence independently. Host labels are operator-assigned; shared addresses are not proof of communication or compromise. Reports may contain sensitive evidence identifiers and analyst notes.</p>'
        +'<h2>Acquisitions and provenance</h2>'+html_table(["Host label","Platform","Evidence SHA-256","Manifest SHA-256","Analyst version","External digest compared","Partial collection","Parser limited","Overall limited","Outcomes","Parser coverage","Detection coverage"],sources)
        +f'<h2>Findings ({min(len(findings),HTML_LIMIT)} of {len(findings)})</h2>'
        +html_table(["Finding ID","Host","Priority","Rule","Disposition","References","Details","Latest review","Recommendation"],
           [(f["finding_id"],f["host_id"],f["severity"],f["rule_id"],f["disposition"],j(f["references"]),j(f["details"]),j(f.get("latest_review",{})),f["recommendation"]) for f in findings[:HTML_LIMIT]])
        +f'<h2>Cross-host candidate links ({min(len(correlation["links"]),HTML_LIMIT)} of {len(correlation["links"])})</h2>'
        +html_table(["Type","Indicator","Gap seconds","References","Limitation"],[(x["type"],x["indicator"],x["gap_seconds"],j(x["references"]),x["limitation"]) for x in correlation["links"][:HTML_LIMIT]])
        +f'<h2>Locally registered IOC matches ({min(len(correlation["ioc_matches"]),HTML_LIMIT)} of {len(correlation["ioc_matches"])})</h2>'
        +html_table(["Kind","Indicator","Host","Role","Time basis","Source"],[(x["kind"],x["value"],x["host_id"],x["role"],x["time_basis"],j(x["source"])) for x in correlation["ioc_matches"][:HTML_LIMIT]])
        +f'<h2>Review history ({min(len(reviews),HTML_LIMIT)} of {len(reviews)})</h2>'
        +html_table(["Finding ID","Disposition","Analyst","UTC","Note"],[(r["finding_id"],r["disposition"],r["analyst"],r["reviewed_utc"],r["note"]) for r in reviews[:HTML_LIMIT]])
        +'<h2>Limitations</h2><p>'+html.escape(correlation["limitation"])+'</p><p>Limited result: '+str(correlation["limited"]).lower()+'. HTML tables are capped; full findings, links, IOC matches, review history and coverage are in technical.json and CSV exports. Verify the final SHA256SUMS inventory before use.</p>')

def write_case_report(db,out,correlation):
    # Caller validates outputs against database and all imported evidence roots.
    summary=case_summary(db);findings=finding_rows(db)
    reviews=[dict(row) for row in db.execute("SELECT * FROM reviews ORDER BY review_id")]
    indicators=[dict(row) for row in db.execute("SELECT * FROM iocs ORDER BY kind,value")]
    out.mkdir(mode=0o700)
    for name,value in (("executive.html",executive(summary,findings,correlation)),("technical.html",technical(summary,findings,correlation,reviews))):
        with exclusive(out/name) as f:f.write(value)
    with exclusive(out/"technical.json") as f:
        json.dump({"schema":"artifacthog.case_report/1","generated_utc":now(),"analysis_version":__version__,"summary":summary,
                   "findings":findings,"correlation":correlation,"registered_iocs":indicators,"review_history":reviews},f,ensure_ascii=True,indent=2);f.write("\n")
    csv_table(out/"findings.csv",("finding_id","host_id","severity","rule_id","disposition","evidence_sha256","references_json","details_json","review_json","recommendation"),
              ([x["finding_id"],x["host_id"],x["severity"],x["rule_id"],x["disposition"],x["evidence_sha256"],j(x["references"]),j(x["details"]),j(x.get("latest_review",{})),x["recommendation"]] for x in findings))
    csv_table(out/"correlations.csv",("kind","indicator","gap_seconds","references_json","limitation"),
              ([x["type"],x["indicator"],x["gap_seconds"],j(x["references"]),x["limitation"]] for x in correlation["links"]))
    csv_table(out/"ioc_matches.csv",("kind","value","host_id","evidence_sha256","analysis_version","role","timestamp","time_basis","source_json","note"),
              ([x[k] for k in ("kind","value","host_id","evidence_sha256","analysis_version","role","timestamp","time_basis")]+[j(x["source"]),x["indicator_note"]] for x in correlation["ioc_matches"]))
    csv_table(out/"reviews.csv",("finding_id","disposition","analyst","reviewed_utc","note"),
              ([r[k] for k in ("finding_id","disposition","analyst","reviewed_utc","note")] for r in reviews))
    with exclusive(out/"SHA256SUMS") as f:
        for name in sorted(FILES):
            with (out/name).open("rb") as stream:digest=hashlib.file_digest(stream,"sha256").hexdigest()
            f.write(f"{digest}  {name}\n")
    return {"limited":correlation["limited"],"files":list(FILES),"findings":len(findings),"candidate_links":len(correlation["links"])}
