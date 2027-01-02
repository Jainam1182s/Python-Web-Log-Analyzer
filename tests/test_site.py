import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from release import check_site
from tools.build_demo import build_pages


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.local = []
        self.ids = []

    def handle_starttag(self, tag, attrs):
        data = dict(attrs)
        if "id" in data:
            self.ids.append(data["id"])
        for key in ("href", "src"):
            if data.get(key):
                link = urlsplit(data[key])
                if not link.scheme and not link.netloc:
                    self.local.append(link)


class Website(unittest.TestCase):
    def test_public_navigation(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            build_pages(folder)
            check_site(folder)
            pages = {}
            for file in folder.glob("*.html"):
                parsed = Links()
                parsed.feed(file.read_text("utf8"))
                self.assertEqual(len(parsed.ids), len(set(parsed.ids)), file.name)
                pages[file.name] = parsed
            for name, page in pages.items():
                for link in page.local:
                    target = link.path or name
                    self.assertTrue((folder/target).is_file(), (name, target))
                    if link.fragment:
                        self.assertIn(link.fragment, pages[target].ids)
            self.assertTrue({"store.html","journal.html","pen.html","cart.html"}.isdisjoint(pages))
            self.assertNotIn("exercise", pages["index.html"].ids)
            self.assertNotIn("batchBtn", pages["demo.html"].ids)
            self.assertIn("exercise", pages["demo.html"].ids)
            demo = (folder/"demo.html").read_text("utf8")
            self.assertLess(demo.index('id="chain"'), demo.index('id="technical"'))
            self.assertLess(demo.index('id="chain"'), demo.index('id="advanced"'))
