"""Generate complementary executive and technical case reports in English/Spanish."""
from collections import Counter
import html
import json
from . import __version__
from .casework import case_summary, finding_rows, now
from .report import csv_table, exclusive, html_table, write_inventory, write_variants
from .report_locale import wording, warning_rows, finding_display

HTML_LIMIT=1000
FILES=("executive.html","technical.html","technical.json","findings.csv","correlations.csv","ioc_matches.csv","reviews.csv")
STYLE="body{font:16px system-ui;margin:2rem;color:#173047;background:#f8fafc;max-width:110rem}table{border-collapse:collapse;width:100%;font-size:13px;background:white}td,th{border:1px solid #d6dde4;padding:.5rem;text-align:left;overflow-wrap:anywhere;max-width:28rem}th{background:#e5edf5}h2{margin-top:2rem}code{overflow-wrap:anywhere}.warning{border-left:4px solid #af6800;padding:1rem;background:#fff4db}"

def page(title,body,language="en"):
    return (f'<!doctype html><html lang="{language}"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            '<title>'+html.escape(title)+'</title><style>'+STYLE+'</style></head><body><h1>'+html.escape(title)+'</h1>'+body+'</body></html>')

def j(value,ascii=True):
    return json.dumps(value,ensure_ascii=ascii,sort_keys=True,separators=(",",":"))

def helpers(language):
    def t(s,**kw):return wording(language,s,**kw)
    def esc(s):return html.escape(str(s),quote=True)
    def section(s,**kw):return "<h2>"+esc(t(s,**kw))+"</h2>"
    def tbl(headers,rows):return html_table([t(x) for x in headers],rows)
    def p(value):return "<p>"+esc(t(value))+"</p>"
    def warning(value):return '<p class="warning">'+esc(t(value))+'</p>'
    return t,esc,section,tbl,p,warning

def executive(summary,findings,correlation,language="en",generated=None):
    t,esc,section,tbl,p,warning=helpers(language)
    active=[f for f in findings if f["disposition"]!="dismissed"]
    severity=Counter(f["severity"] for f in active)
    review=Counter(f["disposition"] for f in findings)
    priorities=Counter((f["severity"],f["title"],f["recommendation"]) for f in active)
    order={"high":0,"medium":1,"low":2,"informational":3}
    rows=[(t(k[0]),t(k[1]),v,t(k[2])) for k,v in sorted(priorities.items(),key=lambda x:(order.get(x[0][0],99),x[0][1]))]
    a=summary["acquisitions"]
    gaps=[("Partial collection",sum(x["collection_limited"] for x in a)),
          ("Parser limitations",sum(x["analysis_limited"] for x in a)),
          ("Any detection/analysis limit",sum(x["limited"] for x in a)),
          ("No independent digest compared",sum(not x["digest_compared"] for x in a)),
          ("Status envelope not validated",sum(not x["status_validated"] for x in a)),
          ("Different analyst version",sum(x["analysis_version"]!=__version__ for x in a))]
    scope=[("Operator-labelled hosts",summary["hosts"]),("Verified imports at ingestion",len(a)),("Normalized events",summary["counts"]["events"]),
           ("Cross-host shared-IP candidate links",sum(x["type"]=="shared_ip_observation" for x in correlation["links"])),
           ("Cross-host registered file-hash leads",sum(x["type"]=="shared_registered_file_hash" for x in correlation["links"])),
           ("Exact locally registered IOC matches",len(correlation["ioc_matches"]))]
    return page(t("ArtifactHog — executive case summary"),
        '<p>'+esc(t("Case"))+': <b>'+esc(summary["case"]["case_id"])+'</b> | '+esc(t("Report time (UTC)"))+': '+esc(generated or now())+'</p>'
        +warning("Suggested investigative priorities are not incident severity or attribution. Automated matches are candidates; confirmed/dismissed states are analyst decisions. Zero matches cannot establish a clean environment.")
        +tbl(["Scope","Count"],[(t(k),v) for k,v in scope])
        +section("Findings by priority (excluding dismissed)")+tbl(["Priority","Count"],[(t(k),severity[k]) for k in ("high","medium","low","informational")])
        +section("Analyst dispositions")+tbl(["Disposition","Count"],[(t(k),review[k]) for k in ("unreviewed","investigating","confirmed","dismissed")])
        +section("Recommended investigation priorities")+tbl(["Priority","Finding type","Count","Recommended next step"],rows)
        +section("Evidence coverage and constraints")+tbl(["Coverage consideration","Acquisitions"],[(t(k),v) for k,v in gaps])
        +'<p>'+esc(t("Limited result"))+': '+esc(t(str(correlation["limited"]).lower()))+'. '+esc(t("Review the technical report for source references, precise time bases, collection outcomes, IOC matches and limitations. Reverify original copies before escalation. No external service was queried."))+'</p>',language)

def coverage_display(coverage,lang):
    return {key:{k:wording(lang,v) if k in ("status","collection_status") else v for k,v in value.items()} for key,value in coverage.items()}

def acquisition_display(summary,lang):
    result=[]
    for a in summary["acquisitions"]:
        result.append({"evidence_sha256":a["evidence_sha256"],
                       "outcomes":{wording(lang,k):v for k,v in a["outcomes"].items()},
                       "coverage":coverage_display(a["coverage"],lang),
                       "detection_coverage":coverage_display(a["detection_coverage"],lang),
                       "warnings":warning_rows(a["warnings"],lang),
                       "detection_warnings":warning_rows(a["detection_warnings"],lang)})
    return result

def technical(summary,findings,correlation,reviews,language="en"):
    t,esc,section,tbl,p,warning=helpers(language)
    shown=acquisition_display(summary,language)
    sources=[(a["host_id"],a["platform"],a["evidence_sha256"],a["manifest_sha256"],a["analysis_version"],t(a["digest_compared"]),t(a["collection_limited"]),t(a["analysis_limited"]),t(a["limited"]),j(view["outcomes"],False),j(view["coverage"],False),j(view["detection_coverage"],False)) for a,view in zip(summary["acquisitions"],shown)]
    warnings=[(a["host_id"],a["evidence_sha256"],w.get("artifact",""),w["reason"]) for a,view in zip(summary["acquisitions"],shown) for w in view["warnings"]+view["detection_warnings"]]
    return page(t("ArtifactHog — technical case report"),
        '<p>'+esc(t("Case"))+': <b>'+esc(summary["case"]["case_id"])+'</b> | '+esc(t("Analysis version"))+': '+esc(__version__)+'</p>'
        +warning("Derived local index; sources were verified at ingestion, not re-read by this report. Reverify the original evidence independently. Host labels are operator-assigned; shared addresses are not proof of communication or compromise. Reports may contain sensitive evidence identifiers and analyst notes.")
        +section("Acquisitions and provenance")+tbl(["Host label","Platform","Evidence SHA-256","Manifest SHA-256","Analyst version","External digest compared","Partial collection","Parser limited","Overall limited","Outcomes","Parser coverage","Detection coverage"],sources)
        +section("Warnings")+tbl(["Host","Evidence SHA-256","Artifact","Reason"],warnings[:HTML_LIMIT])
        +section("Findings ({shown} of {total})",shown=min(len(findings),HTML_LIMIT),total=len(findings))
        +tbl(["Finding ID","Host","Priority","Rule","Title","Disposition","References","Details","Latest review","Recommendation"],
           [(f["finding_id"],f["host_id"],t(f["severity"]),f["rule_id"],t(f["title"]),t(f["disposition"]),j(f["references"]),j(f["details"]),j(f.get("latest_review",{})),t(f["recommendation"])) for f in findings[:HTML_LIMIT]])
        +section("Cross-host candidate links ({shown} of {total})",shown=min(len(correlation["links"]),HTML_LIMIT),total=len(correlation["links"]))
        +tbl(["Type","Indicator","Gap seconds","References","Limitation"],[(t(x["type"]),x["indicator"],x["gap_seconds"],j(x["references"]),t(x["limitation"])) for x in correlation["links"][:HTML_LIMIT]])
        +section("Locally registered IOC matches ({shown} of {total})",shown=min(len(correlation["ioc_matches"]),HTML_LIMIT),total=len(correlation["ioc_matches"]))
        +tbl(["Kind","Indicator","Host","Role","Time basis","Source"],[(x["kind"],x["value"],x["host_id"],t(x["role"]),t(x["time_basis"]),j(x["source"])) for x in correlation["ioc_matches"][:HTML_LIMIT]])
        +section("Review history ({shown} of {total})",shown=min(len(reviews),HTML_LIMIT),total=len(reviews))
        +tbl(["Finding ID","Disposition","Analyst","UTC","Note"],[(r["finding_id"],t(r["disposition"]),r["analyst"],r["reviewed_utc"],r["note"]) for r in reviews[:HTML_LIMIT]])
        +section("Limitations")+p(correlation["limitation"])+'<p>'+esc(t("Limited result"))+': '+esc(t(str(correlation["limited"]).lower()))+'. '+esc(t("HTML tables are capped; full findings, links, IOC matches, review history and coverage are in technical.json and CSV exports. Verify the final SHA256SUMS inventory before use."))+'</p>',language)

def write_case_report(db,out,correlation,language="en"):
    # Caller validates outputs against database and all imported evidence roots.
    summary=case_summary(db);findings=finding_rows(db);generated=now()
    reviews=[dict(row) for row in db.execute("SELECT * FROM reviews ORDER BY review_id")]
    indicators=[dict(row) for row in db.execute("SELECT * FROM iocs ORDER BY kind,value")]
    def variant(dest,lang):
        for name,value in (("executive.html",executive(summary,findings,correlation,lang,generated)),("technical.html",technical(summary,findings,correlation,reviews,lang))):
            with exclusive(dest/name) as f:f.write(value)
        # Keep canonical finding fields and correlation provenance; provide a localized display.
        display={"acquisitions":acquisition_display(summary,lang),
                 "correlation_limitation":wording(lang,correlation["limitation"]),
                 "case_limitation":wording(lang,summary["limitation"])}
        with exclusive(dest/"technical.json") as f:
            json.dump({"schema":"artifacthog.case_report/1","generated_utc":generated,"analysis_version":__version__,"report_language":lang,
                       "summary":summary,"findings":[{**x,"display":finding_display(x,lang)} for x in findings],
                       "correlation":correlation,"registered_iocs":indicators,"review_history":reviews,"display":display},f,ensure_ascii=True,indent=2);f.write("\n")
        csv_table(dest/"findings.csv",("finding_id","host_id","severity","rule_id","disposition","evidence_sha256","references_json","details_json","review_json","recommendation","title"),
                  ([x["finding_id"],x["host_id"],x["severity"],x["rule_id"],x["disposition"],x["evidence_sha256"],j(x["references"]),j(x["details"]),j(x.get("latest_review",{})),wording(lang,x["recommendation"]),wording(lang,x["title"])] for x in findings))
        csv_table(dest/"correlations.csv",("kind","indicator","gap_seconds","references_json","limitation"),
                  ([x["type"],x["indicator"],x["gap_seconds"],j(x["references"]),wording(lang,x["limitation"])] for x in correlation["links"]))
        csv_table(dest/"ioc_matches.csv",("kind","value","host_id","evidence_sha256","analysis_version","role","timestamp","time_basis","source_json","note"),
                  ([x[k] for k in ("kind","value","host_id","evidence_sha256","analysis_version","role","timestamp","time_basis")]+[j(x["source"]),x["indicator_note"]] for x in correlation["ioc_matches"]))
        csv_table(dest/"reviews.csv",("finding_id","disposition","analyst","reviewed_utc","note"),
                  ([r[k] for k in ("finding_id","disposition","analyst","reviewed_utc","note")] for r in reviews))
        write_inventory(dest,FILES)
        return {"limited":correlation["limited"],"files":list(FILES),"findings":len(findings),"candidate_links":len(correlation["links"]),"report_language":lang}
    return write_variants(out,language,FILES,variant)
