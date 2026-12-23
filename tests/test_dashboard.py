from html.parser import HTMLParser
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "ha_crash_monitor"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "id" in attributes:
            self.ids.append(attributes["id"])
        if tag == "script":
            self.scripts.append(attributes["src"])


class DashboardTests(unittest.TestCase):
    def test_assets_and_unique_controls(self):
        page = Page()
        page.feed((APP / "dashboard.html").read_text())
        self.assertEqual(len(page.ids), len(set(page.ids)))
        self.assertTrue({"zip", "zipstate", "sessions", "logstate", "diagnosistitle", "incidents", "csv"} <= set(page.ids))
        self.assertEqual(page.scripts, ["dashboard.js", "bundle.js"])
        dockerfile = (APP / "Dockerfile").read_text()
        self.assertTrue({"smartwindow", "smartmetric", "smartgraphs", "smartalerts"} <= set(page.ids))
        for asset in page.scripts + ["dashboard.html", "dashboard.css", "reporting.py", "analysis.py", "logbook.py", "trends.py"]:
            self.assertTrue((APP / asset).exists())
            self.assertIn(asset, dockerfile)

    @unittest.skipUnless(shutil.which("node"), "Node.js ontbreekt")
    def test_download_controller(self):
        subprocess.run(["node", str(ROOT / "tests" / "dashboard.js")], check=True, timeout=10)
