"""Desktop adapters for the existing verified, bounded local case API.

No Tk, external requests or persistent database connections. All methods may
run on a worker; no GUI action constructs shell commands or arbitrary SQL.
"""
from pathlib import Path
from . import casework as c
from .case_report import write_case_report
from .report_locale import languages

PAGE_SIZE=100
CORRELATION_PREVIEW=500

class Workspace:
    """One trusted, analyst-selected local case, no cross-thread SQLite handle."""
    def __init__(self,path):
        self.path=Path(path).absolute()

    @classmethod
    def create(cls,path,case_id):
        c.init_case(path,case_id)
        return cls(path)

    def summary(self):
        with c.database(self.path,readonly=True) as db:
            db.execute("BEGIN")
            return c.case_summary(db)

    def import_evidence(self,host,evidence,verifier,expected=None):
        imported=c.ingest(self.path,host,evidence,verifier,expected)
        return imported,self.summary()

    def events(self,host=None,event_type=None,start=None,end=None,offset=0):
        with c.database(self.path,readonly=True) as db:
            db.execute("BEGIN")
            return c.search_events(db,host,event_type,start,end,PAGE_SIZE,offset)

    def findings(self,offset=0):
        with c.database(self.path,readonly=True) as db:
            db.execute("BEGIN")
            rows=c.finding_rows(db,PAGE_SIZE+1,offset)
            return {"findings":rows[:PAGE_SIZE],"next_offset":offset+PAGE_SIZE if len(rows)>PAGE_SIZE else None,
                    "limited":c.case_summary(db)["limited"]}

    def review(self,finding_id,disposition,analyst,note):
        with c.database(self.path) as db:
            c.review(db,finding_id,disposition,analyst,note)
        return self.summary()

    def history(self,finding_id):
        if not c.HEX.fullmatch(finding_id):raise ValueError("invalid finding ID")
        with c.database(self.path,readonly=True) as db:
            return [dict(row) for row in db.execute("SELECT * FROM reviews WHERE finding_id=? ORDER BY review_id",(finding_id,))]

    def iocs(self):
        with c.database(self.path,readonly=True) as db:
            return [dict(row) for row in db.execute("SELECT * FROM iocs ORDER BY kind,value")]

    def register_ioc(self,indicator,note):
        with c.database(self.path) as db:
            c.add_ioc(db,indicator,note)
        return self.iocs(),self.summary()

    def correlations(self,window=3600,include_private=False,source_only=False):
        with c.database(self.path,readonly=True) as db:
            db.execute("BEGIN")
            result=c.correlate(db,window,include_private,source_only)
        # UI preview is deliberately bounded; CLI/report retain the full bounded result.
        return {**result,"total_links":len(result["links"]),"total_ioc_matches":len(result["ioc_matches"]),
                "links":result["links"][:CORRELATION_PREVIEW],"ioc_matches":result["ioc_matches"][:CORRELATION_PREVIEW]}

    def report(self,output,language="both",window=3600,include_private=False,source_only=False):
        languages(language)
        with c.database(self.path,readonly=True) as db:
            db.execute("BEGIN")
            dest=c.new_case_output(db,output,self.path)
            result=c.correlate(db,window,include_private,source_only)
            summary=write_case_report(db,dest,result,language)
        return {**summary,"path":str(dest)}
