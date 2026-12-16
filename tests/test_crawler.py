import pytest

from vaptscoper.analysis import build_snapshot
from vaptscoper.crawler import CrawlError, crawl
from vaptscoper.db import register_app

HTML = "text/html"
SITE = {
    "https://shop.example/robots.txt": (200, "text/plain", None,
                                        b"User-agent: *\nDisallow: /private\n"),
    "https://shop.example/": (301, "", "https://www.shop.example/", b""),
    "https://www.shop.example/": (200, HTML, None,
        b"<title>Home</title><a href='/login'>in</a><a href='/private'>p</a>"
        b"<a href='/logout'>out</a><a href='https://evil.example/'>x</a>"),
    "https://www.shop.example/login": (200, HTML, None,
        b"<title>Login</title><form method='post' action='/session'>"
        b"<input name='user'></form>"),
}


def test_crawl_ignores_robots_by_default(db):
    app_id = register_app(db, name="shop", canonical_url="shop.example",
                          environment="staging")
    requested = []

    def fetch(url):
        requested.append(url)
        return SITE.get(url, (404, HTML, None, b""))

    crawl(db, app_id, delay=0, fetch=fetch, use_browser=False)

    assert "https://shop.example/private" in requested
    assert not any("evil" in u or "logout" in u for u in requested)


def test_crawl_stays_in_scope_and_imports_evidence(db):
    app_id = register_app(db, name="shop", canonical_url="shop.example",
                          environment="staging")
    requested = []

    def fetch(url):
        requested.append(url)
        return SITE.get(url, (404, HTML, None, b""))

    result = crawl(db, app_id, delay=0, fetch=fetch, use_browser=False,
                   respect_robots=True)

    assert result["pages"] == 2
    assert result["skipped_by_robots"] == 1
    assert not any("evil" in u or "logout" in u or "private" in u for u in requested)
    snap = build_snapshot(db, app_id)
    assert {s["route"] for s in snap["screens"]} >= {"/", "/login"}


def test_crawl_unreachable_site_raises(db):
    app_id = register_app(db, name="down", canonical_url="down.example",
                          environment="staging")

    def fetch(url):
        raise OSError("name not resolved")

    with pytest.raises(CrawlError):
        crawl(db, app_id, delay=0, fetch=fetch, use_browser=False)
