"""Check the operator's routes and the local links used during acceptance."""
import re
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
GUIDES = [
    "README.md",
    "docs/ui-navigation.md",
    "docs/network-ports.md",
    "docs/operator-guide.md",
    "docs/quick-start.md",
    "docs/browser-e2e.md",
]


class GuideTests(unittest.TestCase):
    def test_navigation_lists_current_routes_once(self):
        registry = (ROOT / "frontend/src/sections.ts").read_text(encoding="utf-8")
        guide = (ROOT / "docs/ui-navigation.md").read_text(encoding="utf-8")
        paths = re.findall(r'\bsection\(\s*"(/[^"]*)",', registry)
        server = (ROOT / "backend/cmd/router-api/http_api.go").read_text(encoding="utf-8")
        registered = server.split('mux.Handle("GET /{$}", ui)')[1].split('mux.Handle("GET "+path, ui)')[0]
        self.assertCountEqual(["/"] + re.findall(r'"(/[\w-]+)"', registered), paths)
        # The polling reference below the route map repeats paths by design.
        route_map = guide.split("\n## ", 1)[0]
        documented = re.findall(r"^\| `(/[^\x60]*)` \|", route_map, re.M)
        self.assertIn("/system", paths)
        self.assertCountEqual(documented, paths)

    def test_local_links_and_headings(self):
        for name in GUIDES:
            source = ROOT / name
            for link in re.findall(r"\]\(([^)]+)\)", source.read_text(encoding="utf-8")):
                url = urlsplit(link)
                if url.scheme:
                    continue
                with self.subTest(source=name, link=link):
                    target = source.parent / unquote(url.path) if url.path else source
                    self.assertTrue(target.is_file())
                    if url.fragment:
                        body = target.read_text(encoding="utf-8")
                        headings = re.findall(r"^#+ (.+)$", body, re.M)
                        anchors = {
                            re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-")
                            for h in headings
                        }
                        self.assertIn(unquote(url.fragment), anchors)
