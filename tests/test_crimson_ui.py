"""Static UI regression checks. No server, package processing or binaries are executed."""
import ast
import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def extract_template():
    tree = ast.parse((ROOT / "pairipk_ui.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "INDEX_HTML"
            for target in node.targets
        ):
            return ast.literal_eval(node.value)
    raise AssertionError("INDEX_HTML template missing")

class IdCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name == "id":
                self.ids.append(value)

class CrimsonUIRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = extract_template()

    def test_palette(self):
        colors = set(re.findall(r"#[0-9a-fA-F]{6}\b", self.html.upper()))
        self.assertEqual(colors, {"#000000", "#FF0000", "#FFFFFF"})

    def test_emblem(self):
        self.assertIn('class="brand-emblem"', self.html)
        self.assertIn('aria-label="Crowned MATRIX shield emblem"', self.html)

    def test_responsive_and_accessible_styles(self):
        for text in ("@media(max-width:480px)", "prefers-reduced-motion", ":focus-visible"):
            self.assertIn(text, self.html)

    def test_unique_ids(self):
        collector = IdCollector()
        collector.feed(self.html)
        self.assertTrue(collector.ids)
        self.assertEqual(len(collector.ids), len(set(collector.ids)))

if __name__ == "__main__":
    unittest.main()
