from pathlib import Path
from html.parser import HTMLParser

ROOT = Path(__file__).resolve().parents[1]


class NavigationParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = {}
        self.links = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if "id" in attrs:
            self.ids[attrs["id"]] = (
                self.ids.get(attrs["id"], 0) + 1
            )

        if (
            tag == "a"
            and "nav-link" in attrs.get("class", "").split()
        ):
            self.links.append(attrs["href"])


def test_dashboard_navigation_targets_resolve():
    source = (
        ROOT / "frontend/index.html"
    ).read_text(encoding="utf-8")

    parser = NavigationParser()
    parser.feed(source)

    assert len(parser.links) == 19
    assert len(set(parser.links)) == 19

    assert all(
        href.startswith("#")
        and parser.ids.get(href[1:]) == 1
        for href in parser.links
    )


def test_dashboard_navigation_synchronization_contract():
    source = (
        ROOT / "frontend/index.html"
    ).read_text(encoding="utf-8")

    assert source.count(
        "VYURAX_NAVIGATION_SYNCHRONIZATION"
    ) == 1

    assert 'id="vx-navigation-style"' in source
    assert 'id="vx-navigation-script"' in source
    assert '"aria-current", "location"' in source
    assert '"scroll", scheduleUpdate' in source
    assert '"hashchange", restoreFragment' in source
    assert "--vx-navigation-offset" in source
    assert "--vx-mobile-sidebar-height" in source
