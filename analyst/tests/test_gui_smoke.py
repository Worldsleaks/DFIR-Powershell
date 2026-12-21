"""Native Tk smoke test: mandatory under Xvfb in the Linux CI job."""
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from artifacthog_analysis import casework as c
from artifacthog_analysis import gui
from artifacthog_analysis.gui_backend import Workspace
from artifacthog_analysis.evidence import Evidence
from test_timeline import fixture,fake_verify,digest

REQUIRED=os.environ.get("ARTIFACTHOG_GUI_REQUIRED")=="1"

class DesktopSmoke(unittest.TestCase):
    def setUp(self):
        if not REQUIRED:self.skipTest("GUI smoke requires explicit graphical test environment")
        if gui.tk is None:self.fail("Tkinter required for graphical CI smoke")
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=gui.tk.Tk();self.addCleanup(self.root.destroy)
        self.root.deiconify()
        errors=patch.object(gui.messagebox,"showerror",return_value=None);errors.start();self.addCleanup(errors.stop)
        path=Path(self.temp.name);self.evidence=path/"evidence"
        fixture(self.evidence,extra={
            "System Information/Services.csv":b"Name,PathName\nSynthetic,C:\\Windows\\Temp\\sample.exe\n",
            "System Information/Scheduled Tasks.json":b"[]"})
        self.workspace=Workspace.create(path/"case.sqlite","GUI-SMOKE")
        with patch.object(c,"Evidence",lambda *a:Evidence(*a,verify_fn=fake_verify)):
            self.workspace.import_evidence("host-a",self.evidence,"unused")
        self.desktop=gui.Desktop(self.root,str(self.workspace.path))

    def wait(self):
        deadline=time.monotonic()+15
        while self.desktop.busy and time.monotonic()<deadline:
            self.root.update();time.sleep(.02)
        self.assertFalse(self.desktop.busy,"desktop worker did not finish")
        self.root.update()

    def test_native_widgets_queries_and_report(self):
        self.wait()
        d=self.desktop
        self.assertTrue(d.tabs.winfo_ismapped())
        self.assertEqual(d.metrics["hosts"].get(),"1")
        self.assertEqual(len(d.acquisitions.tree.get_children()),1)
        d.nav[6].invoke();self.root.update()
        self.assertEqual(d.tabs.index(d.tabs.select()),6)
        from artifacthog_analysis.artifact_catalog import inventory
        with Evidence(self.evidence,"unused",verify_fn=fake_verify) as evidence:
            catalog=inventory(evidence)
        d.catalog_rows=catalog["artifacts"];d.filter_artifacts()
        self.assertTrue(d.artifact_table.rows)
        d.artifact_query.set("services.csv");self.root.update()
        self.assertEqual(len(d.artifact_table.rows),1)
        self.assertIn("Services.csv",d.artifact_table.rows[0]["path"])
        d.tabs.select(1);d.search();self.wait();self.assertEqual(len(d.events.rows),3)
        d.tabs.select(2);d.load_findings(0);self.wait();self.assertEqual(len(d.findings.rows),1)
        d.findings.tree.selection_set("0");d.history();self.wait()
        self.assertIn("review_history",d.findings.inspector.get("1.0","end"))
        d.tabs.select(4);d.run_correlation();self.wait();self.assertIn("0/0",d.correlation_status.get())
        d.tabs.select(5)
        output=Path(self.temp.name)/"report"
        with patch.object(gui.filedialog,"asksaveasfilename",return_value=str(output)),patch.object(gui.messagebox,"askyesno",return_value=True):
            d.generate_report()
        self.wait()
        self.assertTrue((output/"en"/"executive.html").is_file())
        self.assertTrue((output/"es"/"technical.html").is_file())
        self.assertTrue((output/"SHA256SUMS").is_file())
        self.assertEqual(d.report_path,str(output))
