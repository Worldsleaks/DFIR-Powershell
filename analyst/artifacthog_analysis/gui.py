"""ArtifactHog local desktop case workspace (optional Tkinter)."""
import argparse
import json
import queue
import threading
import sys

from . import __version__
from .casework import REVIEW_STATES
from .gui_backend import Workspace, PAGE_SIZE
from .artifact_catalog import load_inventory, review_copy
from .enterprise import build_bundle
from .chronoforge_bridge import handoff, review as chronoforge_review
from .ai_review import prepare
from .adaptive_ir import plan as adaptive_plan, SCENARIOS
from .multihost import investigate
from .governance import prepare_share, verify_ledger, resolve_citations, POLICIES
from .native_windows import inspect as inspect_native, KINDS

try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, simpledialog
except ImportError:
    tk=None

BG="#10151e"; PANEL="#192330"; SURFACE="#253448"; TEXT="#f1f5f9"; MUTED="#b1c0d0"; ACCENT="#f2b66e"; BORDER="#36495e"
EVENT_TYPES=("","process","network_connection","log_event","audit_event","software_install_event","windows_event","socket_owner","process_cpu","web_event","prefetch_run")
REPORT_LANGUAGE={"English":"en","Español":"es","English + Español":"both"}

def short(value,n=13):
    value=str(value)
    return value if len(value)<=n else value[:n]+"…"

def display(value):
    return json.dumps(value,ensure_ascii=False,indent=2,sort_keys=True)

class RecordTable:
    """Read-only scrollable records with a separately escaped native text inspector."""
    def __init__(self,parent,columns,height=10):
        self.rows=[]
        self.frame=ttk.Frame(parent,style="Panel.TFrame")
        self.frame.columnconfigure(0,weight=1);self.frame.rowconfigure(0,weight=1)
        ids=[c[0] for c in columns]
        self.tree=ttk.Treeview(self.frame,columns=ids,show="headings",height=height,selectmode="browse")
        for key,label,width in columns:
            self.tree.heading(key,text=label)
            self.tree.column(key,width=width,minwidth=60,stretch=True,anchor="w")
        vertical=ttk.Scrollbar(self.frame,orient="vertical",command=self.tree.yview)
        horizontal=ttk.Scrollbar(self.frame,orient="horizontal",command=self.tree.xview)
        self.tree.configure(yscrollcommand=vertical.set,xscrollcommand=horizontal.set)
        self.tree.grid(row=0,column=0,sticky="nsew");vertical.grid(row=0,column=1,sticky="ns")
        horizontal.grid(row=1,column=0,sticky="ew")
        self.tree.tag_configure("even",background=PANEL)
        self.tree.tag_configure("odd",background=SURFACE)
        self.tree.tag_configure("high",foreground="#ffb5a7")
    def fill(self,rows,values):
        children=self.tree.get_children()
        if children:self.tree.delete(*children)
        self.rows=list(rows)
        for i,row in enumerate(self.rows):
            tags=["even" if i%2==0 else "odd"]
            if row.get("severity")=="high":tags.append("high")
            self.tree.insert("","end",iid=str(i),values=values(row),tags=tags)
    def selected(self):
        selection=self.tree.selection()
        return self.rows[int(selection[0])] if selection else None

class Dialog:
    """Small validated modal; values are kept local and never executed as commands."""
    def __init__(self,parent,title,fields,*,notice=""):
        self.result=None;self.vars={}
        self.win=tk.Toplevel(parent);self.win.title(title);self.win.transient(parent)
        self.win.configure(bg=BG);self.win.resizable(True,False);self.win.columnconfigure(1,weight=1)
        if notice:ttk.Label(self.win,text=notice,style="Muted.TLabel",wraplength=600).grid(row=0,column=0,columnspan=3,padx=16,pady=(15,5),sticky="w")
        for i,(key,label,initial,kind) in enumerate(fields,1):
            ttk.Label(self.win,text=label).grid(row=i,column=0,sticky="w",padx=(16,8),pady=6)
            var=tk.StringVar(master=self.win,value=initial);self.vars[key]=var
            if isinstance(kind,tuple):
                widget=ttk.Combobox(self.win,textvariable=var,values=kind,state="readonly",width=46)
            else:
                widget=ttk.Entry(self.win,textvariable=var,width=60)
            widget.grid(row=i,column=1,padx=6,pady=6,sticky="ew")
            if kind in ("file","evidence"):
                ttk.Button(self.win,text="Browse…",command=lambda v=var,k=kind:self.choose(v,k)).grid(row=i,column=2,padx=(2,16),sticky="ew")
        row=len(fields)+1
        actions=ttk.Frame(self.win)
        actions.grid(row=row,column=0,columnspan=3,sticky="e",padx=16,pady=12)
        ttk.Button(actions,text="Cancel",command=self.win.destroy).pack(side="left",padx=4)
        ttk.Button(actions,text="Continue",style="Accent.TButton",command=self.submit).pack(side="left",padx=4)
        self.win.protocol("WM_DELETE_WINDOW",self.win.destroy)
        self.win.grab_set();parent.wait_window(self.win)
    def choose(self,var,kind):
        if kind=="evidence" and messagebox.askyesno("Evidence source","Select a sealed evidence directory?\nChoose No for a ZIP archive.",parent=self.win):
            picked=filedialog.askdirectory(parent=self.win,title="Select sealed evidence directory",mustexist=True)
        else:
            picked=filedialog.askopenfilename(parent=self.win,title="Select trusted verifier" if kind=="file" else "Select evidence ZIP",
                                             filetypes=[("ZIP archive","*.zip"),("All files","*")] if kind=="evidence" else [("All files","*")])
        if picked:var.set(picked)
    def submit(self):
        self.result={k:v.get().strip() for k,v in self.vars.items()}
        self.win.destroy()

class Desktop:
    def __init__(self,root,initial=None):
        self.root=root;self.workspace=None;self.summary=None;self.busy=False
        self.jobs=queue.Queue();self.buttons=[];self.tables=[];self.offsets={"events":0,"findings":0}
        self.next_offsets={"events":None,"findings":None};self.event_filters=(None,None,None,None)
        self.verifier="";self.report_path="";self.catalog_inputs=None;self.catalog_rows=[]
        root.title("ArtifactHog | DFIR Case Workspace")
        root.geometry("1440x880");root.minsize(1080,680);root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW",self.close)
        self.styles()
        self.header();self.body();self.footer()
        self.update_buttons()
        if initial:self.open_workspace(initial)
        root.after(100,self.poll)

    def styles(self):
        style=ttk.Style(self.root)
        if "clam" in style.theme_names():style.theme_use("clam")
        style.configure(".",background=BG,foreground=TEXT,font=("TkDefaultFont",10))
        style.configure("TFrame",background=BG)
        style.configure("Panel.TFrame",background=PANEL)
        style.configure("TLabel",background=BG,foreground=TEXT)
        style.configure("Muted.TLabel",background=BG,foreground=MUTED)
        style.configure("Section.TLabel",background=BG,foreground=TEXT,font=("TkDefaultFont",14,"bold"))
        style.configure("Nav.TButton",background=PANEL,foreground=MUTED,anchor="w",padding=(12,11),borderwidth=0)
        style.configure("NavActive.TButton",background=SURFACE,foreground=ACCENT,anchor="w",padding=(12,11),borderwidth=0)
        style.configure("Header.TLabel",background=BG,foreground=TEXT,font=("TkDefaultFont",20,"bold"))
        style.configure("Metric.TLabel",background=PANEL,foreground=ACCENT,font=("TkDefaultFont",20,"bold"))
        style.configure("MetricName.TLabel",background=PANEL,foreground=MUTED)
        style.configure("TButton",background=SURFACE,foreground=TEXT,borderwidth=1,padding=(10,7))
        style.map("TButton",background=[("active",BORDER),("disabled",PANEL)],foreground=[("disabled",MUTED)])
        style.configure("Accent.TButton",background=ACCENT,foreground=BG,font=("TkDefaultFont",10,"bold"),padding=(10,7))
        style.map("Accent.TButton",background=[("active","#f5c487"),("disabled",PANEL)],foreground=[("disabled",MUTED)])
        style.configure("TEntry",fieldbackground=SURFACE,foreground=TEXT,insertcolor=TEXT,padding=5)
        style.configure("TCombobox",fieldbackground=SURFACE,foreground=TEXT,padding=5)
        style.map("TCombobox",fieldbackground=[("readonly",SURFACE)],foreground=[("readonly",TEXT)])
        style.configure("TCheckbutton",background=BG,foreground=TEXT)
        style.map("TCheckbutton",background=[("active",BG)])
        style.configure("TNotebook",background=BG,borderwidth=0)
        style.configure("Workspace.TNotebook",background=BG,borderwidth=0)
        style.layout("Workspace.TNotebook.Tab",[])
        style.configure("TNotebook.Tab",background=PANEL,foreground=MUTED,padding=(16,9),font=("TkDefaultFont",10,"bold"))
        style.map("TNotebook.Tab",background=[("selected",SURFACE)],foreground=[("selected",ACCENT)])
        style.configure("Treeview",background=PANEL,fieldbackground=PANEL,foreground=TEXT,rowheight=26,borderwidth=0)
        style.map("Treeview",background=[("selected","#52647b")],foreground=[("selected",TEXT)])
        style.configure("Treeview.Heading",background=SURFACE,foreground=TEXT,padding=(6,7),font=("TkDefaultFont",10,"bold"))
        style.configure("Horizontal.TProgressbar",background=ACCENT,troughcolor=PANEL,bordercolor=PANEL)

    def button(self,parent,text,command,*,requires_case=True,accent=False):
        b=ttk.Button(parent,text=text,command=command,style="Accent.TButton" if accent else "TButton")
        self.buttons.append((b,requires_case));return b

    def header(self):
        top=ttk.Frame(self.root,padding=(22,16,22,10));top.pack(fill="x")
        brand=ttk.Frame(top);brand.pack(side="left",fill="x",expand=True)
        ttk.Label(brand,text="ArtifactHog  /  Analyst",style="Header.TLabel").pack(anchor="w")
        self.case_label=tk.StringVar(value="Local DFIR workspace  •  "+__version__)
        ttk.Label(brand,textvariable=self.case_label,style="Muted.TLabel").pack(anchor="w",pady=(3,0))
        self.button(top,"New case",self.new_case,requires_case=False).pack(side="right",padx=(7,0))
        self.button(top,"Open case",self.choose_case,requires_case=False).pack(side="right",padx=(7,0))
        self.button(top,"Add evidence",self.add_evidence,accent=True).pack(side="right",padx=(7,0))
        self.button(top,"Refresh",self.refresh).pack(side="right")

    def footer(self):
        foot=ttk.Frame(self.root,padding=(22,8,22,12));foot.pack(fill="x")
        self.status=tk.StringVar(value="Open or create a trusted local case. No network service is used.")
        ttk.Label(foot,textvariable=self.status,style="Muted.TLabel",wraplength=900).pack(side="left",fill="x",expand=True)
        self.progress=ttk.Progressbar(foot,mode="indeterminate",length=120);self.progress.pack(side="right")

    def body(self):
        shell=ttk.Frame(self.root);shell.pack(fill="both",expand=True,padx=18,pady=6)
        side=ttk.Frame(shell,style="Panel.TFrame",padding=(10,14));side.pack(side="left",fill="y",padx=(0,12))
        ttk.Label(side,text="INVESTIGATION",style="MetricName.TLabel").pack(anchor="w",padx=9,pady=(0,8))
        self.tabs=ttk.Notebook(shell,style="Workspace.TNotebook");self.tabs.pack(side="left",fill="both",expand=True)
        self.nav=[]
        sections=(("Overview",self.overview),("Events",self.events_tab),("Findings",self.findings_tab),
                  ("Indicators",self.ioc_tab),("Correlations",self.correlations_tab),("Reports",self.reports_tab),
                  ("Artifacts",self.artifacts_tab))
        for index,(name,build) in enumerate(sections):
            page=ttk.Frame(self.tabs,padding=14);self.tabs.add(page,text=name);build(page)
            nav=ttk.Button(side,text=name,style="Nav.TButton",width=15,command=lambda i=index:self.tabs.select(i))
            nav.pack(fill="x",pady=2);self.nav.append(nav)
        ttk.Separator(side).pack(fill="x",pady=12)
        ttk.Label(side,text="LOCAL WORKSPACE",style="MetricName.TLabel").pack(anchor="w",padx=9)
        ttk.Label(side,text="No automatic upload",style="MetricName.TLabel").pack(anchor="w",padx=9,pady=5)
        self.tabs.bind("<<NotebookTabChanged>>",self.nav_changed)
        self.nav_changed()

    def nav_changed(self,event=None):
        active=self.tabs.index(self.tabs.select())
        for index,nav in enumerate(self.nav):
            nav.configure(style="NavActive.TButton" if index==active else "Nav.TButton")

    def table(self,parent,columns,height=10,detail=True):
        table=RecordTable(parent,columns,height);table.frame.pack(fill="both",expand=True,pady=(4,4))
        self.tables.append(table)
        if detail:
            inspector=tk.Text(parent,height=7,wrap="word",background=PANEL,foreground=TEXT,insertbackground=TEXT,
                              relief="flat",padx=10,pady=8,highlightthickness=1,highlightbackground=BORDER)
            inspector.pack(fill="x",pady=(5,0));inspector.configure(state="disabled")
            table.inspector=inspector
            table.tree.bind("<<TreeviewSelect>>",lambda _:self.inspect(table))
        return table

    def inspect(self,table,data=None):
        if not hasattr(table,"inspector"):return
        value=table.selected() if data is None else data
        table.inspector.configure(state="normal");table.inspector.delete("1.0","end")
        if value is not None:table.inspector.insert("1.0",display(value))
        table.inspector.configure(state="disabled")

    def overview(self,page):
        ttk.Label(page,text="Investigation overview",style="Section.TLabel").pack(anchor="w",pady=(0,10))
        actions=ttk.Frame(page);actions.pack(fill="x",pady=(0,12))
        for title,desc,action,label in (
            ("Collect only","Run a native collector on the authorized endpoint. No desktop required.",lambda:self.tabs.select(6),"Browse artifacts"),
            ("Investigate a case","Import verified evidence, review findings and generate reports.",self.new_case,"Create case")):
            panel=ttk.Frame(actions,style="Panel.TFrame",padding=12);panel.pack(side="left",fill="x",expand=True,padx=(0,8))
            ttk.Label(panel,text=title,style="MetricName.TLabel").pack(anchor="w")
            ttk.Label(panel,text=desc,style="MetricName.TLabel",wraplength=320).pack(anchor="w",pady=5)
            self.button(panel,label,action,requires_case=False).pack(anchor="w")
        self.metrics={}
        metricbar=ttk.Frame(page);metricbar.pack(fill="x",pady=(0,12))
        for key,title in (("hosts","HOSTS"),("acquisitions","ACQUISITIONS"),("events","EVENTS"),("findings","FINDINGS"),("iocs","REGISTERED IOCs")):
            card=ttk.Frame(metricbar,style="Panel.TFrame",padding=(14,12))
            card.pack(side="left",fill="x",expand=True,padx=(0,6))
            variable=tk.StringVar(value="—");self.metrics[key]=variable
            ttk.Label(card,textvariable=variable,style="Metric.TLabel").pack(anchor="w")
            ttk.Label(card,text=title,style="MetricName.TLabel").pack(anchor="w")
        self.coverage=tk.StringVar(value="No case loaded.")
        ttk.Label(page,textvariable=self.coverage,style="Muted.TLabel",wraplength=1100).pack(anchor="w",pady=(0,10))
        ttk.Label(page,text="Verified acquisitions").pack(anchor="w")
        self.acquisitions=self.table(page,[("host","Host",150),("platform","Platform",95),("digest","Evidence SHA-256",200),
            ("version","Analyst version",130),("events","Events",75),("flags","Coverage",135),("date","Imported UTC",180)])

    def field(self,parent,label,var,width=18,values=None):
        group=ttk.Frame(parent);group.pack(side="left",padx=(0,8),fill="x",expand=True)
        ttk.Label(group,text=label,style="Muted.TLabel").pack(anchor="w")
        widget=ttk.Combobox(group,textvariable=var,values=values,state="readonly",width=width) if values is not None else ttk.Entry(group,textvariable=var,width=width)
        widget.pack(fill="x",pady=(3,0));return widget

    def events_tab(self,page):
        filters=ttk.Frame(page);filters.pack(fill="x")
        self.event_host=tk.StringVar();self.event_type=tk.StringVar();self.event_start=tk.StringVar();self.event_end=tk.StringVar()
        self.host_combo=self.field(filters,"Host (all if blank)",self.event_host,15,("",))
        self.field(filters,"Event type (all if blank)",self.event_type,19,EVENT_TYPES)
        self.field(filters,"Start UTC (optional)",self.event_start,22)
        self.field(filters,"End UTC (optional)",self.event_end,22)
        self.button(filters,"Search",self.search,accent=True).pack(side="left",anchor="s")
        nav=ttk.Frame(page);nav.pack(fill="x",pady=(8,0))
        self.event_page=tk.StringVar(value="Run a search.")
        ttk.Label(nav,textvariable=self.event_page,style="Muted.TLabel").pack(side="left")
        self.event_prev=self.button(nav,"Previous",lambda:self.load_events(max(0,self.offsets["events"]-PAGE_SIZE)))
        self.event_prev.pack(side="right",padx=4)
        self.event_next=self.button(nav,"Next",lambda:self.load_events(self.next_offsets["events"]))
        self.event_next.pack(side="right")
        self.events=self.table(page,[("time","UTC",190),("host","Host",125),("type","Event type",145),("basis","Time basis",160),("id","Event",90),("artifact","Artifact",260)])

    def findings_tab(self,page):
        bar=ttk.Frame(page);bar.pack(fill="x")
        self.button(bar,"Load findings",lambda:self.load_findings(0),accent=True).pack(side="left")
        self.button(bar,"Review selected",self.review_finding).pack(side="left",padx=6)
        self.button(bar,"Review history",self.history).pack(side="left")
        self.finding_page=tk.StringVar(value="Load the findings index.")
        ttk.Label(bar,textvariable=self.finding_page,style="Muted.TLabel").pack(side="left",padx=10)
        self.finding_prev=self.button(bar,"Previous",lambda:self.load_findings(max(0,self.offsets["findings"]-PAGE_SIZE)))
        self.finding_prev.pack(side="right",padx=4)
        self.finding_next=self.button(bar,"Next",lambda:self.load_findings(self.next_offsets["findings"]))
        self.finding_next.pack(side="right")
        self.findings=self.table(page,[("priority","Priority",80),("status","Disposition",120),("host","Host",145),("rule","Rule",110),("title","Candidate finding",345),("id","Finding ID",170)])
        ttk.Label(page,text="Automated matches are candidates; dispositions are analyst decisions, not automatic incident verdicts.",style="Muted.TLabel",wraplength=1000).pack(anchor="w",pady=5)

    def ioc_tab(self,page):
        bar=ttk.Frame(page);bar.pack(fill="x")
        self.button(bar,"Load indicators",self.load_iocs).pack(side="left")
        self.button(bar,"Register IOC",self.add_ioc,accent=True).pack(side="left",padx=6)
        ttk.Label(bar,text="Local exact IP and persistence-file SHA-256 only; no external lookup.",style="Muted.TLabel").pack(side="left",padx=8)
        self.iocs=self.table(page,[("kind","Type",105),("value","Indicator",365),("note","Analyst note",320),("utc","Registered UTC",170)])

    def policy_controls(self,parent):
        bar=ttk.Frame(parent);bar.pack(fill="x",pady=(0,8))
        window=tk.StringVar(value="3600");private=tk.BooleanVar(value=False);source=tk.BooleanVar(value=False)
        ttk.Label(bar,text="IP window (seconds)").pack(side="left")
        ttk.Entry(bar,textvariable=window,width=8).pack(side="left",padx=8)
        ttk.Checkbutton(bar,text="Include non-global IPs",variable=private).pack(side="left",padx=8)
        ttk.Checkbutton(bar,text="Source timestamps only (IP links)",variable=source).pack(side="left",padx=8)
        return window,private,source

    def correlations_tab(self,page):
        self.correlation_options=self.policy_controls(page)
        bar=ttk.Frame(page);bar.pack(fill="x")
        self.button(bar,"Run correlation",self.run_correlation,accent=True).pack(side="left")
        self.correlation_status=tk.StringVar(value="No correlation run.")
        ttk.Label(bar,textvariable=self.correlation_status,style="Muted.TLabel").pack(side="left",padx=10)
        tabs=ttk.Notebook(page);tabs.pack(fill="both",expand=True,pady=(8,0))
        leads=ttk.Frame(tabs,padding=5);matches=ttk.Frame(tabs,padding=5)
        tabs.add(leads,text="Cross-host leads");tabs.add(matches,text="Local IOC matches")
        self.links=self.table(leads,[("type","Candidate type",185),("indicator","Indicator",245),("hosts","Hosts",240),("gap","Gap (s)",90),("confidence","Confidence",100)])
        self.matches=self.table(matches,[("kind","Type",95),("value","Indicator",260),("host","Host",145),("role","Role",190),("time","UTC",190)])
        ttk.Label(page,text="Shared indicators are not proof of lateral movement or common compromise. Full bounded results are available in reports.",style="Muted.TLabel",wraplength=1000).pack(anchor="w",pady=5)

    def reports_tab(self,page):
        ttk.Label(page,text="Export executive and technical case reports",style="Header.TLabel").pack(anchor="w",pady=(6,10))
        ttk.Label(page,text="Choose a new report directory outside evidence. HTML is offline; full JSON/CSV and SHA-256 inventories are included.",style="Muted.TLabel",wraplength=1000).pack(anchor="w",pady=(0,14))
        langbar=ttk.Frame(page);langbar.pack(fill="x",pady=(4,12))
        ttk.Label(langbar,text="Report language").pack(side="left",padx=(0,12))
        self.language=tk.StringVar(value="English + Español")
        ttk.Combobox(langbar,textvariable=self.language,values=tuple(REPORT_LANGUAGE),state="readonly",width=24).pack(side="left")
        self.report_options=self.policy_controls(page)
        self.button(page,"Generate report…",self.generate_report,accent=True).pack(anchor="w",pady=10)
        self.report_label=tk.StringVar(value="No report generated in this session.")
        ttk.Label(page,textvariable=self.report_label,wraplength=1000,style="Muted.TLabel").pack(anchor="w",pady=8)
        self.button(page,"Copy report path",self.copy_report).pack(anchor="w")
        self.button(page,"Enterprise AI bundle…",self.generate_enterprise,requires_case=False).pack(anchor="w",pady=(12,0))
        workflows=ttk.Frame(page);workflows.pack(anchor="w",pady=8)
        self.button(workflows,"ChronoForge export…",lambda:self.derived_workflow("ChronoForge",handoff),requires_case=False).pack(side="left",padx=(0,8))
        self.button(workflows,"Prepare AI review…",lambda:self.derived_workflow("AI review",prepare),requires_case=False).pack(side="left",padx=(0,8))
        self.button(workflows,"Windows artifact…",self.native_workflow,requires_case=False).pack(side="left")
        self.button(page,"Review ChronoForge citations…",self.chronoforge_review_workflow,requires_case=False).pack(anchor="w",pady=8)
        self.button(page,"Adaptive IR plan…",self.adaptive_workflow,requires_case=False).pack(anchor="w",pady=8)
        self.button(page,"Multi-host investigation…",self.multihost_workflow,requires_case=False).pack(anchor="w",pady=8)
        gov=ttk.Frame(page);gov.pack(anchor="w",pady=8)
        self.button(gov,"Minimized AI share…",self.governed_share_workflow,requires_case=False).pack(side="left",padx=(0,8))
        self.button(gov,"Verify custody…",self.custody_workflow,requires_case=False).pack(side="left",padx=(0,8))
        self.button(gov,"Resolve GOV citations…",self.governed_review_workflow,requires_case=False).pack(side="left")
        ttk.Label(page,text="Open the HTML files manually from the output directory. Review data-handling rules before sharing; verify SHA256SUMS.",wraplength=1000,style="Muted.TLabel").pack(anchor="w",pady=10)

    def artifacts_tab(self,page):
        ttk.Label(page,text="Individual evidence artifacts",style="Section.TLabel").pack(anchor="w",pady=(0,6))
        ttk.Label(page,text="Open a verified extraction directly, without creating a case. Review raw data before sending any copy to an approved AI.",style="Muted.TLabel",wraplength=880).pack(anchor="w",pady=(0,11))
        bar=ttk.Frame(page);bar.pack(fill="x")
        self.button(bar,"Open extraction…",self.open_artifacts,requires_case=False,accent=True).pack(side="left")
        self.copy_artifact_button=self.button(bar,"Create review copy…",self.copy_artifact,requires_case=False)
        self.copy_artifact_button.pack(side="left",padx=8)
        self.artifact_query=tk.StringVar()
        ttk.Label(bar,text="Filter path / format").pack(side="left",padx=(12,6))
        ttk.Entry(bar,textvariable=self.artifact_query,width=24).pack(side="left",fill="x",expand=True)
        self.artifact_query.trace_add("write",lambda *_:self.filter_artifacts())
        self.artifact_status=tk.StringVar(value="No extraction opened.")
        ttk.Label(page,textvariable=self.artifact_status,style="Muted.TLabel",wraplength=850).pack(anchor="w",pady=8)
        self.artifact_table=self.table(page,[("path","Artifact path",320),("format","Format",90),("bytes","Bytes",100),("status","Outcome",110),("sha","SHA-256",180)])
        self.artifact_table.tree.bind("<<TreeviewSelect>>",lambda _: (self.inspect(self.artifact_table),self.update_buttons()))
        ttk.Label(page,text="Raw review copies are not anonymized. Originals are never modified. No file is sent automatically.",style="Muted.TLabel",wraplength=880).pack(anchor="w",pady=6)

    def filter_artifacts(self):
        if not hasattr(self,"artifact_table"):return
        query=self.artifact_query.get().casefold().strip()
        rows=[r for r in self.catalog_rows if not query or query in (r["path"]+" "+r["format"]+" "+r["status"]).casefold()]
        self.artifact_table.fill(rows[:500],lambda r:(r["path"],r["format"],f'{r["bytes"]:,}',r["status"],short(r["sha256"],24)))
        self.inspect(self.artifact_table)
        self.update_buttons()

    def open_artifacts(self):
        d=Dialog(self.root,"Open verified extraction",[
            ("evidence","Sealed ZIP or directory","","evidence"),("verifier","Trusted Verify executable",self.verifier,"file"),
            ("digest","Independent SHA-256 (optional)","","text")],
            notice="The extraction can be inspected without importing a case. The external digest is optional; without it only internal consistency is checked.")
        if not d.result:return
        r=d.result
        if not r["evidence"] or not r["verifier"]:return
        def done(result):
            self.catalog_inputs=(r["evidence"],r["verifier"],r["digest"] or None)
            self.catalog_rows=result["artifacts"];self.verifier=r["verifier"]
            self.artifact_status.set(f'{result["total_artifacts"]:,} individual artifacts • {result["catalog_source"]} catalog • {"independent digest compared" if result["digest_compared"] else "internal consistency only"} • first 500 matching rows shown')
            self.filter_artifacts()
        self.run("Verifying extraction and reading catalog…",lambda:load_inventory(r["evidence"],r["verifier"],r["digest"] or None),done)

    def copy_artifact(self):
        row=self.artifact_table.selected()
        if not row or not self.catalog_inputs:return
        if not messagebox.askyesno("Sensitive raw review copy","Create an unredacted local copy of this one artifact and provenance JSON? Review and minimize it before sharing. No upload will occur.",parent=self.root):return
        output=filedialog.asksaveasfilename(parent=self.root,title="Choose a NEW review-copy directory",initialfile="artifact-review")
        if not output:return
        source,verifier,expected=self.catalog_inputs
        self.run("Reverifying selected artifact and writing local review copy…",
            lambda:review_copy(source,verifier,expected,row["path"],output,row["sha256"]),
            lambda result:self.status.set("Local raw review copy created: "+result["path"]))

    def update_buttons(self):
        for button,required in self.buttons:
            button.configure(state="disabled" if self.busy or required and self.workspace is None else "normal")
        if hasattr(self,"copy_artifact_button"):
            self.copy_artifact_button.configure(state="normal" if not self.busy and self.catalog_inputs and self.artifact_table.selected() else "disabled")
        if self.workspace is not None and not self.busy:
            for name,prev,nxt in (("events",self.event_prev,self.event_next),("findings",self.finding_prev,self.finding_next)):
                if not self.offsets[name]:prev.configure(state="disabled")
                if self.next_offsets[name] is None:nxt.configure(state="disabled")

    def run(self,description,work,done):
        if self.busy:return False
        self.busy=True;self.status.set(description);self.progress.start(12);self.update_buttons()
        def worker():
            try:self.jobs.put((done,True,work()))
            except Exception as exc:self.jobs.put((done,False,type(exc).__name__))
        # Do not terminate an in-flight database transaction on normal window close.
        threading.Thread(target=worker,daemon=False,name="artifacthog-case-worker").start()
        return True

    def poll(self):
        try:
            done,ok,result=self.jobs.get_nowait()
        except queue.Empty:
            pass
        else:
            self.busy=False;self.progress.stop()
            if ok:
                self.status.set("Operation completed. Inspect coverage and candidate limitations.")
                try:done(result)
                except Exception:
                    self.status.set("Result could not be displayed; inspect the case with the CLI.")
            else:
                self.status.set("Operation failed ("+result+"). No success is assumed; inspect inputs and any incomplete output.")
                messagebox.showerror("ArtifactHog","Operation failed ("+result+"). Check trusted paths, digest, duplicate imports, limits and case schema.",parent=self.root)
            self.update_buttons()
        self.root.after(100,self.poll)

    def present_summary(self,summary,reset=False):
        self.summary=summary
        if reset:
            for table in self.tables:
                if table is not self.artifact_table:table.fill([],lambda _:());self.inspect(table)
            self.offsets={"events":0,"findings":0};self.next_offsets={"events":None,"findings":None}
            self.event_page.set("Run a search.");self.finding_page.set("Load the findings index.")
            self.correlation_status.set("No correlation run.");self.report_path="";self.report_label.set("No report generated in this session.")
            self.event_host.set("");self.event_type.set("");self.event_start.set("");self.event_end.set("")
        self.case_label.set(summary["case"]["case_id"]+"  •  "+short(self.workspace.path,88))
        for key,var in self.metrics.items():var.set(f'{summary["hosts"] if key=="hosts" else summary["counts"][key]:,}')
        partial=sum(a["limited"] for a in summary["acquisitions"]);unanchored=sum(not a["digest_compared"] for a in summary["acquisitions"])
        self.coverage.set(f'{partial} limited acquisitions  •  {unanchored} without independent digest comparison  •  Derived index; originals not reverified on refresh.')
        self.acquisitions.fill(summary["acquisitions"],lambda a:(a["host_id"],a["platform"],short(a["evidence_sha256"],24),a["analysis_version"],a["event_count"],
            "Limited" if a["limited"] else "Recorded outcomes",a["imported_utc"]))
        hosts=("",*sorted({a["host_id"] for a in summary["acquisitions"]}))
        self.host_combo.configure(values=hosts)

    def open_workspace(self,path,create=None):
        def work():
            ws=Workspace.create(path,create) if create is not None else Workspace(path)
            return ws,ws.summary()
        def done(pair):
            self.workspace,summary=pair;self.present_summary(summary,reset=True);self.tabs.select(0)
        self.run("Opening local case database…",work,done)

    def choose_case(self):
        path=filedialog.askopenfilename(parent=self.root,title="Open trusted local case",filetypes=[("SQLite case","*.sqlite *.db *.sqlite3"),("All files","*")])
        if path and messagebox.askyesno("Trusted database","Open only a case created and controlled by you. Continue?",parent=self.root):
            self.open_workspace(path)

    def new_case(self):
        path=filedialog.asksaveasfilename(parent=self.root,title="Create new local case database",defaultextension=".sqlite",filetypes=[("SQLite case","*.sqlite")])
        if not path:return
        case_id=simpledialog.askstring("New case","Case ID (letters, digits, dot, underscore or hyphen):",parent=self.root)
        if case_id:self.open_workspace(path,case_id)

    def refresh(self):
        if self.workspace:self.run("Reading case summary…",self.workspace.summary,self.present_summary)

    def add_evidence(self):
        if not self.workspace:return
        d=Dialog(self.root,"Import verified evidence",[
            ("host","Confirmed host label","","text"),("evidence","Sealed ZIP or directory","","evidence"),
            ("verifier","Trusted Verify executable",self.verifier,"file"),("digest","Independent SHA-256 (optional)","","text")],
            notice="The selected host label must identify the true endpoint. Evidence is verified before the atomic import; no raw logs or command lines are copied into the case.")
        r=d.result
        if not r:return
        if not r["host"] or not r["evidence"] or not r["verifier"]:
            messagebox.showwarning("Missing input","Host, evidence and trusted Verify executable are required.",parent=self.root);return
        question="Confirm authorized evidence, correct host identity and trusted verifier."
        if not r["digest"]:question+="\nNo independent digest supplied; only internal consistency is checked."
        if not messagebox.askyesno("Confirm import",question,parent=self.root):return
        self.verifier=r["verifier"];ws=self.workspace
        def done(pair):
            imported,summary=pair;self.present_summary(summary,reset=True)
            self.status.set("Import committed" + (" with reported limitations." if imported["limited"] else "."))
        self.run("Verifying and importing evidence…",lambda:ws.import_evidence(r["host"],r["evidence"],r["verifier"],r["digest"] or None),done)

    def search(self):
        self.event_filters=tuple(v.get().strip() or None for v in (self.event_host,self.event_type,self.event_start,self.event_end))
        self.load_events(0)

    def load_events(self,offset):
        if self.workspace is None or offset is None:return
        ws=self.workspace;filters=self.event_filters
        def done(result):
            rows=result["events"];self.events.fill(rows,lambda e:(e["timestamp"],e["host_id"],e["type"],e["time_basis"],e["id"],e["source"]["artifact"]))
            self.inspect(self.events);self.offsets["events"]=offset;self.next_offsets["events"]=result["next_offset"]
            self.event_page.set(f'{offset+1 if rows else 0}–{offset+len(rows)}  •  '+("limited case" if result["limited"] else "recorded coverage"))
        self.run("Searching bounded timeline…",lambda:ws.events(*filters,offset),done)

    def load_findings(self,offset):
        if self.workspace is None or offset is None:return
        ws=self.workspace
        def done(result):
            rows=result["findings"];self.findings.fill(rows,lambda f:(f["severity"],f["disposition"],f["host_id"],f["rule_id"],f["title"],short(f["finding_id"],20)))
            self.inspect(self.findings);self.offsets["findings"]=offset;self.next_offsets["findings"]=result["next_offset"]
            self.finding_page.set(f'{offset+1 if rows else 0}–{offset+len(rows)}  •  '+("limited case" if result["limited"] else "recorded coverage"))
        self.run("Loading candidate findings…",lambda:ws.findings(offset),done)

    def review_finding(self):
        row=self.findings.selected()
        if not row or self.workspace is None:
            messagebox.showinfo("Select a finding","Select a candidate finding first.",parent=self.root);return
        dlg=Dialog(self.root,"Record analyst disposition",[
            ("state","Disposition",row["disposition"],REVIEW_STATES),("analyst","Analyst label","","text"),
            ("note","Review note","","text")],notice="This appends a local review record. The automated rule and evidence references remain unchanged.")
        if not dlg.result:return
        r=dlg.result;ws=self.workspace
        def done(summary):self.present_summary(summary);self.load_findings(self.offsets["findings"])
        self.run("Recording analyst review…",lambda:ws.review(row["finding_id"],r["state"],r["analyst"],r["note"]),done)

    def history(self):
        row=self.findings.selected()
        if not row or self.workspace is None:return
        ws=self.workspace;self.run("Reading selected finding review history…",lambda:ws.history(row["finding_id"]),lambda rows:self.inspect(self.findings,{"finding_id":row["finding_id"],"review_history":rows}))

    def show_iocs(self,rows):
        self.iocs.fill(rows,lambda r:(r["kind"],r["value"],r["note"],r["added_utc"]));self.inspect(self.iocs)
    def load_iocs(self):
        if self.workspace:self.run("Reading local indicator registry…",self.workspace.iocs,self.show_iocs)
    def add_ioc(self):
        if not self.workspace:return
        dlg=Dialog(self.root,"Register an approved local IOC",[("value","Typed indicator (ip: or sha256:)","","text"),("note","Analyst note","","text")],
                   notice="Exact local matching only. No external service will receive this indicator.")
        if not dlg.result:return
        r=dlg.result;ws=self.workspace
        def done(pair):rows,summary=pair;self.present_summary(summary);self.show_iocs(rows)
        self.run("Adding local indicator…",lambda:ws.register_ioc(r["value"],r["note"]),done)

    def options(self,variables):
        try:
            window=int(variables[0].get())
            if not 1<=window<=86400:raise ValueError()
        except ValueError:
            messagebox.showwarning("Invalid window","Enter an integer from 1 to 86,400 seconds.",parent=self.root);return None
        return window,variables[1].get(),variables[2].get()

    def run_correlation(self):
        if not self.workspace:return
        options=self.options(self.correlation_options)
        if options is None:return
        ws=self.workspace
        def done(r):
            self.links.fill(r["links"],lambda x:(x["type"],x["indicator"],", ".join(y["host_id"] for y in x["references"]),x["gap_seconds"] if x["gap_seconds"] is not None else "—",x["confidence"]))
            self.matches.fill(r["ioc_matches"],lambda x:(x["kind"],x["value"],x["host_id"],x["role"],x["timestamp"]))
            self.inspect(self.links);self.inspect(self.matches)
            self.correlation_status.set(f'{len(r["links"])}/{r["total_links"]} links; {len(r["ioc_matches"])}/{r["total_ioc_matches"]} IOC matches shown • limited: {r["limited"]}')
        self.run("Computing bounded cross-host candidates…",lambda:ws.correlations(*options),done)

    def generate_report(self):
        if not self.workspace:return
        options=self.options(self.report_options)
        if options is None:return
        path=filedialog.asksaveasfilename(parent=self.root,title="Choose a NEW directory name for report",initialfile=self.summary["case"]["case_id"]+"-report")
        if not path:return
        lang=REPORT_LANGUAGE[self.language.get()];ws=self.workspace
        if not messagebox.askyesno("Generate local report","Create a new sensitive case report directory with the selected language(s)?",parent=self.root):return
        def done(result):
            self.report_path=result["path"];self.report_label.set(result["path"]+"\nLanguages: "+result["report_language"]+"  •  Limited: "+str(result["limited"]))
            self.status.set("Report generated. Verify the SHA256SUMS inventory before use.")
        self.run("Generating and hashing report files…",lambda:ws.report(path,lang,*options),done)

    def generate_enterprise(self):
        dialog=Dialog(self.root,"Enterprise AI bundle",[
            ("manifest","Approved case manifest","","file"),("verifier","Trusted Verify executable","","file")],
            notice="All acquisitions require externally recorded SHA-256 digests. Output is local and pseudonymized, not anonymous. See the Enterprise operator guide.")
        if not dialog.result or not all(dialog.result.values()):return
        path=filedialog.asksaveasfilename(parent=self.root,title="Choose a NEW directory name for incident bundle",initialfile="incident-ai")
        if not path:return
        inputs=dialog.result
        def done(result):
            self.report_path=path
            self.report_label.set(path+"\nHosts: "+str(result["hosts"])+" • Candidate links: "+str(result["correlations"])+" • Limited: "+str(result["limited"]))
            self.status.set("Enterprise bundle generated. Review coverage and verify SHA256SUMS before sharing.")
        self.run("Verifying approved acquisitions and building enterprise bundle…",lambda:build_bundle(inputs["manifest"],inputs["verifier"],path),done)

    def derived_workflow(self,title,operation):
        source=filedialog.askdirectory(parent=self.root,title="Select verified pseudonymized derivative folder",mustexist=True)
        if not source:return
        dialog=Dialog(self.root,title,[("digest","Recorded SHA256SUMS digest","","text")],
            notice="Choose an independently recorded SHA-256 digest of the input checksum inventory. This verifies derivative consistency, not source authenticity. No upload.")
        if not dialog.result or not dialog.result["digest"]:return
        path=filedialog.asksaveasfilename(parent=self.root,title="Choose a NEW directory for output",initialfile="artifacthog-derivative")
        if not path:return
        def done(result):
            self.report_path=path;self.report_label.set(path+"\nEvents: "+str(result["events"]))
        self.run("Checking hashes and creating local derivative…",lambda:operation(source,dialog.result["digest"],path),done)

    def chronoforge_review_workflow(self):
        bridge=filedialog.askdirectory(parent=self.root,title="Select the sealed ArtifactHog ChronoForge bridge",mustexist=True)
        if not bridge:return
        case=filedialog.askdirectory(parent=self.root,title="Select the sealed ChronoForge case",mustexist=True)
        if not case:return
        dialog=Dialog(self.root,"ChronoForge citation review",[
            ("digest","Recorded bridge SHA256SUMS digest","","text"),
            ("case_digest","Recorded ChronoForge manifest.json digest","","text"),
            ("request","CF citation request JSON","","file")],
            notice="Bind exact CF event citations to original acquisition references. This does not confirm claims, execute actions or upload evidence.")
        if not dialog.result or not all(dialog.result.values()):return
        path=filedialog.asksaveasfilename(parent=self.root,title="Choose a NEW directory for citation review",initialfile="chronoforge-review")
        if not path:return
        data=dialog.result
        def done(result):
            self.report_path=path;self.report_label.set(path+"\nBound citations: "+str(len(result["citations"]))+" • Review required")
        self.run("Checking case and bridge lineage…",lambda:chronoforge_review(bridge,data["digest"],case,data["case_digest"],data["request"],path),done)

    def governed_share_workflow(self):
        source=filedialog.askdirectory(parent=self.root,title="Select verified pseudonymized AI-ready export or enterprise bundle",mustexist=True)
        if not source:return
        dialog=Dialog(self.root,"Minimized AI share — restricted review",[
            ("digest","Recorded SHA256SUMS digest","","text"),
            ("policy","Disclosure policy","minimal",POLICIES)],
            notice="The share is NOT approved for disclosure. Keep the separately sealed private mapping local. Minimal uses hourly time buckets; technical retains more typed context.")
        if not dialog.result or not dialog.result["digest"]:return
        path=filedialog.asksaveasfilename(parent=self.root,title="Choose a NEW directory for the share candidate",initialfile="governed-share")
        if not path:return
        private=filedialog.asksaveasfilename(parent=self.root,title="Choose a separate NEW PRIVATE directory — never share",initialfile="private-governance-map")
        if not private:return
        data=dialog.result
        def done(result):
            self.report_path=path
            self.report_label.set(path+"\nRecords: "+str(result["records"])+" • Restricted review only\nPrivate mapping: "+private+" (DO NOT SHARE)")
        self.run("Checking hashes and minimizing typed records…",lambda:prepare_share(source,data["digest"],path,private,data["policy"]),done)

    def custody_workflow(self):
        dialog=Dialog(self.root,"Verify signed custody checkpoint",[
            ("ledger","Ledger JSON","","file"),("digest","Recorded ledger SHA-256","","text"),
            ("trust","Independent trust roster JSON","","file"),("trust_digest","Recorded trust roster SHA-256","","text")],
            notice="Verifies signatures, chain links and allowed role transitions. Signed attestations do not prove physical custody or actual acquisition authenticity.")
        if not dialog.result or not all(dialog.result.values()):return
        data=dialog.result
        def done(result):
            self.report_path=None
            self.report_label.set("Custody signatures valid • Entries: "+str(result["entries"])+" • Subjects: "+str(len(result["subjects"]))+"\nHead: "+result["head_sha256"])
        self.run("Checking independent trust and signed custody chain…",lambda:verify_ledger(data["ledger"],data["digest"],data["trust"],data["trust_digest"]),done)

    def governed_review_workflow(self):
        share=filedialog.askdirectory(parent=self.root,title="Select sealed share candidate",mustexist=True)
        if not share:return
        private=filedialog.askdirectory(parent=self.root,title="Select separate PRIVATE mapping",mustexist=True)
        if not private:return
        source=filedialog.askdirectory(parent=self.root,title="Select original verified AI-ready derivatives",mustexist=True)
        if not source:return
        dialog=Dialog(self.root,"Resolve GOV citations locally",[
            ("share_digest","Recorded share SHA256SUMS digest","","text"),
            ("private_digest","Recorded private SHA256SUMS digest","","text"),
            ("source_digest","Recorded source SHA256SUMS digest","","text"),("request","Citation request JSON","","file")],
            notice="Checks exact citations against the original derivative and local map. It does not validate AI conclusions or authorize execution.")
        if not dialog.result or not all(dialog.result.values()):return
        path=filedialog.asksaveasfilename(parent=self.root,title="Choose a NEW PRIVATE directory for citation review",initialfile="private-citation-review")
        if not path:return
        data=dialog.result
        def done(result):
            self.report_path=path;self.report_label.set(path+"\nBound citations: "+str(len(result["citations"]))+" • PRIVATE review required")
        self.run("Checking share, private map and source citations…",lambda:resolve_citations(share,data["share_digest"],private,data["private_digest"],source,data["source_digest"],data["request"],path),done)

    def adaptive_workflow(self):
        source=filedialog.askdirectory(parent=self.root,title="Select a single AI-ready acquisition folder",mustexist=True)
        if not source:return
        dialog=Dialog(self.root,"Adaptive IR — review only",[
            ("digest","Recorded SHA256SUMS digest","","text"),
            ("scenario","Investigation scenario","general",tuple(SCENARIOS)),
            ("families","Custom families (comma-separated)","","text")],
            notice="The planner checks independently recorded hashes and proposes evidence follow-up only. It never collects, executes commands or uploads data.")
        if not dialog.result or not dialog.result["digest"]:return
        path=filedialog.asksaveasfilename(parent=self.root,title="Choose a NEW directory for the plan",initialfile="adaptive-ir-plan")
        if not path:return
        data=dialog.result
        def done(result):
            self.report_path=path;self.report_label.set(path+"\nReview actions: "+str(len(result["actions"]))+" • No execution authorized")
        self.run("Checking evidence quality and preparing an offline plan…",lambda:adaptive_plan(source,data["digest"],path,data["scenario"],data["families"].split(",") if data["families"] else ()),done)

    def multihost_workflow(self):
        source=filedialog.askdirectory(parent=self.root,title="Select an enterprise AI bundle",mustexist=True)
        if not source:return
        dialog=Dialog(self.root,"Multi-host investigation",[
            ("digest","Recorded SHA256SUMS digest","","text"),
            ("scenario","Investigation scenario","general",tuple(s for s in SCENARIOS if s!="custom")),
            ("window","Peer correlation window (seconds)","1800","text")],
            notice="Verify the outer and acquisition checksum inventories. Candidate relationships do not prove compromise or host identity. No collection or upload.")
        if not dialog.result or not dialog.result["digest"]:return
        path=filedialog.asksaveasfilename(parent=self.root,title="Choose a NEW directory for the investigation",initialfile="multihost-investigation")
        if not path:return
        data=dialog.result
        def done(result):
            self.report_path=path;self.report_label.set(path+"\nHosts: "+str(len(result["hosts"]))+" • Review candidates: "+str(result["candidate_links"]))
        self.run("Checking acquisition lineage and preparing multi-host investigation…",lambda:investigate(source,data["digest"],path,data["scenario"],int(data["window"])),done)

    def native_workflow(self):
        dialog=Dialog(self.root,"Extracted Windows artifact",[
            ("source","Authorized extracted file","","file"),("digest","Recorded file SHA-256","","text"),
            ("kind","Format","prefetch",KINDS),("record","MFT record bytes","1024","text"),("sector","MFT sector bytes","512","text")],
            notice="Limited offline parsers only. Not a raw disk reader. MAM compression and native Amcache/Shimcache/SRUM are not decoded.")
        if not dialog.result or not all(dialog.result.values()):return
        path=filedialog.asksaveasfilename(parent=self.root,title="Choose a NEW directory for native analysis",initialfile="native-evidence")
        if not path:return
        data=dialog.result
        def done(result):
            self.report_path=path;self.report_label.set(path+"\nRecords: "+str(result["records"])+" • Limited: "+str(result["limited"]))
        self.run("Verifying extracted file and decoding bounded metadata…",lambda:inspect_native(data["source"],data["digest"],data["kind"],path,int(data["record"]),int(data["sector"])),done)

    def copy_report(self):
        if self.report_path:
            self.root.clipboard_clear();self.root.clipboard_append(self.report_path);self.status.set("Report directory path copied.")

    def close(self):
        if self.busy:
            messagebox.showinfo("Operation running","Wait for the current operation to finish before closing the workspace.",parent=self.root);return
        self.root.destroy()

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--db",help="trusted local SQLite case to open")
    args=p.parse_args(argv)
    if tk is None:
        print("Tkinter is unavailable. Install your OS Python/Tk component or use the casework CLI.",file=sys.stderr);return 1
    try:root=tk.Tk()
    except tk.TclError:
        print("A graphical desktop session is required. Use the casework CLI on headless hosts.",file=sys.stderr);return 1
    Desktop(root,args.db);root.mainloop();return 0

if __name__=="__main__":raise SystemExit(main())
