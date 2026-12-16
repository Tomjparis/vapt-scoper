"""Crawler: map a registered app and turn what it serves into evidence for the
normal import pipeline.

By default each page is loaded in a headless browser so JavaScript runs and
every network call is attributed to the page and phase that triggered it. A
few pages of each kind are also interacted with (safe clicks, optionally form
submission). robots.txt is not a security control, so it is ignored unless
asked for, and the paths it lists are visited too. Crawling stays on the app's
host (and its www variant), is rate-limited and capped."""

from __future__ import annotations

import gzip
import json
import re
import time
import urllib.error
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urldefrag, urljoin, urlsplit
from urllib.robotparser import RobotFileParser

from . import browser, importers, recon
from .config import MAX_HAR_ENTRIES
from .db import Database, utcnow
from .importers.dom import _Collector
from .sanitize import normalize_path

USER_AGENT = "vapt-scoper/1.0 (passive inventory crawler)"
DEFAULT_MAX_PAGES = 1000
MAX_PAGE_BYTES = 2 * 1024 * 1024
DELAY_SECONDS = 0.5
TIMEOUT_SECONDS = 10
TIME_BUDGET_SECONDS = 5 * 60 * 60
INTERACT_PER_KIND = 2          # pages of each kind that get clicked through
MAX_INTERACTED = 50            # and no more than this many pages in total
SUBMIT_PER_KIND = 1
MAX_FORM_SUBMITS = 15
CHECKPOINT_EVERY = 100         # save what has been found so far every N pages

_HTML_TYPES = ("text/html", "application/xhtml+xml")
_SKIP_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".pdf",
                  ".zip", ".gz", ".mp4", ".mp3", ".woff", ".woff2", ".css", ".js",
                  ".apk", ".dmg", ".exe", ".xml", ".json")
# a GET on these can change state on a badly behaved app
_SKIP_WORDS = ("logout", "log-out", "signout", "sign-out", "delete", "remove",
               "unsubscribe")
# well-known places an application describes or exposes its API: path, label,
# and what the body must look like. A single-page app often answers 200 to
# every path, so a bare status code proves nothing.
def _looks_json(mime, body):
    return "json" in mime or body.lstrip()[:1] in (b"{", b"[")


def _looks_xml(mime, body):
    return "html" not in mime and body.lstrip()[:1] == b"<"


def _looks_text(mime, body):
    return mime.startswith("text/plain") and b"<html" not in body[:300].lower()


def _looks_swagger_ui(mime, body):
    return b"swagger" in body.lower()[:200_000]


def _looks_graphql(mime, body):
    return "json" in mime or b"graphql" in body.lower()[:5000]


def _looks_sourcemap(mime, body):
    return b'"mappings"' in body[:2_000_000] and b'"version"' in body[:2000]


PROBE_PATHS = (
    ("/sitemap.xml", "sitemap", _looks_xml),
    ("/openapi.json", "OpenAPI document", _looks_json),
    ("/swagger.json", "Swagger document", _looks_json),
    ("/v3/api-docs", "OpenAPI (Spring)", _looks_json),
    ("/api-docs", "API docs", _looks_json),
    ("/swagger-ui/index.html", "Swagger UI", _looks_swagger_ui),
    ("/graphql", "GraphQL endpoint", _looks_graphql),
    ("/actuator/health", "Spring Actuator", _looks_json),
    ("/.well-known/security.txt", "security.txt", _looks_text),
    ("/humans.txt", "humans.txt", _looks_text),
    ("/manifest.json", "web app manifest", _looks_json),
)


class CrawlError(Exception):
    pass


def _online() -> bool:
    import socket
    for host in (("1.1.1.1", 443), ("8.8.8.8", 53)):
        try:
            socket.create_connection(host, timeout=3).close()
            return True
        except OSError:
            continue
    return False


def _wait_online(limit: float = 900.0) -> bool:
    """Pause while the machine has no internet. True once it is back."""
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if _online():
            return True
        time.sleep(10)
    return False


_NETWORK_DOWN = ("ERR_INTERNET_DISCONNECTED", "ERR_NETWORK_CHANGED", "ERR_NAME_NOT_RESOLVED",
                 "ERR_CONNECTION_RESET", "ERR_NETWORK_IO_SUSPENDED")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are followed by the crawl loop so each hop is scope-checked."""

    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _fetch(url: str, opener=None):
    """GET one URL. Returns (status, mime, location, body)."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "text/html,*/*;q=0.8"})
    try:
        resp = (opener or _OPENER).open(req, timeout=TIMEOUT_SECONDS)
    except urllib.error.HTTPError as exc:
        resp = exc                      # 3xx/4xx/5xx are still observations
    with resp:
        headers = resp.headers
        mime = (headers.get("Content-Type") or "").split(";")[0].strip().lower()
        body = resp.read(MAX_PAGE_BYTES)
        if headers.get("Content-Encoding") == "gzip":
            try:
                body = gzip.decompress(body)[:MAX_PAGE_BYTES]
            except (OSError, EOFError):
                body = b""
        return resp.getcode(), mime, headers.get("Location"), body


def _in_scope(url: str, app_host: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return False
    return parts.netloc.lower().removeprefix("www.") == app_host.removeprefix("www.")


def _robots(start_url: str, fetch) -> list[str]:
    """Lines of the site's robots.txt, or [] if there is none."""
    url = urljoin(start_url, "/robots.txt")
    try:
        for _ in range(4):
            status, _, location, body = fetch(url)
            if 300 <= status < 400 and location:
                url = urljoin(url, location)
                continue
            if status == 200:
                return body.decode("utf-8", errors="replace").splitlines()
            break
    except (OSError, ValueError):
        pass
    return []


def _robots_paths(lines: list[str]) -> list[str]:
    """Concrete paths named by Disallow/Allow rules (wildcards skipped)."""
    paths = []
    for line in lines:
        name, _, value = line.split("#", 1)[0].partition(":")
        value = value.strip()
        if (name.strip().lower() in ("disallow", "allow") and value.startswith("/")
                and value != "/" and "*" not in value and "$" not in value
                and value not in paths):
            paths.append(value)
    return paths


def _sitemap_urls(start: str, lines: list[str], fetch, app_host: str, limit=3000) -> list[str]:
    """Page URLs from sitemap.xml (and any sitemaps robots.txt names)."""
    queue = [urljoin(start, "/sitemap.xml")]
    queue += [line.split(":", 1)[1].strip() for line in lines
              if line.lower().startswith("sitemap:")]
    urls, seen = [], set()
    while queue and len(urls) < limit and len(seen) < 12:
        sm = queue.pop(0)
        if sm in seen or not _in_scope(sm, app_host):
            continue
        seen.add(sm)
        try:
            status, _, _, body = fetch(sm)
        except (OSError, ValueError):
            continue
        if status != 200:
            continue
        text = body.decode("utf-8", errors="replace")
        for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", text)[:limit]:
            if loc.endswith((".xml", ".xml.gz")) and "sitemap" in loc.lower():
                queue.append(loc)
            elif _in_scope(loc, app_host):
                urls.append(loc)
    return urls[:limit]


def _crawlable(url: str, app_host: str) -> bool:
    try:
        path = urlsplit(url).path.lower()
    except ValueError:
        return False
    return (_in_scope(url, app_host) and not path.endswith(_SKIP_SUFFIXES)
            and not any(w in url.lower() for w in _SKIP_WORDS))


def _static_visit(url: str, fetch):
    """Plain GET with the same result shape as a browser visit."""
    status, mime, location, body = fetch(url)
    entry = {"request": {"method": "GET", "url": url},
             "response": {"status": status, "content": {"mimeType": mime}}}
    if 300 <= status < 400 and location:
        return [entry], urljoin(url, location), None
    html = body if status == 200 and mime in _HTML_TYPES and body else None
    return [entry], url, html


def _probe(start: str, fetch, source_maps=()) -> list[dict]:
    found = []
    for path, note, valid in PROBE_PATHS:
        try:
            status, mime, _, body = fetch(urljoin(start, path))
        except (OSError, ValueError):
            continue
        if status in (401, 403) and "html" not in mime:
            found.append({"path": path, "status": status, "note": f"{note}: access restricted"})
        elif status == 200 and valid(mime, body):
            found.append({"path": path, "status": status, "note": f"{note} ({mime})"})
    for url in source_maps:
        try:
            status, mime, _, body = fetch(url)
        except (OSError, ValueError):
            continue
        if status == 200 and _looks_sourcemap(mime, body):
            found.append({"path": urlsplit(url).path, "status": status,
                          "note": "source map is publicly readable (exposes original code)"})
    return found


# ------------------------------------------------------------------ crawling
def crawl(db: Database, app_id: str, *, max_pages: int = DEFAULT_MAX_PAGES,
          delay: float = DELAY_SECONDS, fetch=_fetch, use_browser: bool = True,
          respect_robots: bool = False, interact: bool = True,
          submit_forms: bool = False, confirm_production: bool = False,
          session_file: str | None = None, time_budget: int = TIME_BUDGET_SECONDS,
          progress=None, checkpoint_every: int = CHECKPOINT_EVERY, gateway=None) -> dict:
    """Crawl the app's canonical URL and import the results.

    gateway: a started gateway.Gateway; all requests then go through it."""
    if gateway is not None and fetch is _fetch:
        opener = gateway.opener(_NoRedirect)
        fetch = lambda url: _fetch(url, opener)
    app = importers.get_app(db, app_id)
    if submit_forms and app["environment"] == "production" and not confirm_production:
        raise CrawlError("submitting forms on a production environment needs explicit"
                         " confirmation, because it can create real records")
    options = {"max_pages": max_pages, "delay": delay, "respect_robots": respect_robots,
               "interact": interact, "submit_forms": submit_forms,
               "time_budget": time_budget, "progress": progress,
               "checkpoint_every": checkpoint_every}
    note = ""
    if use_browser:
        try:
            with browser.session(app["host"], storage_state=session_file,
                                 proxy=gateway.proxy_url if gateway else None) as sess:
                return _crawl(db, app, sess, fetch, mode="browser",
                              authenticated=bool(session_file), **options)
        except browser.BrowserUnavailable as exc:
            note = f"browser unavailable ({exc}); JavaScript was not executed"
    result = _crawl(db, app, None, fetch, mode="static", authenticated=False, **options)
    if note:
        result["errors"].insert(0, note)
    return result


def _crawl(db, app, sess, fetch, *, mode, authenticated, max_pages, delay, respect_robots,
           interact, submit_forms, time_budget, progress, checkpoint_every) -> dict:
    start = app["canonical_url"]
    if urlsplit(start).path == "":
        start += "/"
    journey = "crawl (logged in)" if authenticated else "crawl"
    lines = _robots(start, fetch)
    rules = RobotFileParser()
    rules.parse(lines)
    deadline = time.monotonic() + time_budget

    queue = deque([start])
    # robots.txt and sitemap.xml name areas that links may never reach
    if not respect_robots:
        queue.extend(u for u in (urljoin(start, p) for p in _robots_paths(lines))
                     if _crawlable(u, app["host"]))
    sitemap = _sitemap_urls(start, lines, fetch, app["host"])
    deferred = deque(u for u in sitemap if _crawlable(u, app["host"]))
    seen: set = set()
    entries, pages, snapshots = [], [], []
    visits, skipped_robots, errors, submits, interacted = 0, 0, [], 0, 0
    kind_visits: dict = {}

    while (queue or deferred) and visits < max_pages and time.monotonic() < deadline:
        # links first (they show real navigation); sitemap URLs fill the gaps
        url = urldefrag(queue.popleft() if queue else deferred.popleft())[0]
        parts = urlsplit(url)
        # one visit per host + route shape (/item/1 and /item/2 are one route)
        route = normalize_path(parts.path or "/")[0]
        key = (parts.scheme, parts.netloc.lower(), route)
        if key in seen:
            continue
        seen.add(key)
        if respect_robots and not rules.can_fetch(USER_AGENT, url):
            skipped_robots += 1
            continue
        if visits:
            time.sleep(delay)
        signature = recon.route_signature(route)
        nth = kind_visits.get(signature, 0)
        kind_visits[signature] = nth + 1
        try:
            if sess is not None:
                do_submit = submit_forms and nth < SUBMIT_PER_KIND and submits < MAX_FORM_SUBMITS
                before = len(sess.forms_submitted)
                full = nth < INTERACT_PER_KIND and interacted < MAX_INTERACTED
                interacted += full
                found, final_url, body = sess.visit(
                    url, interact=interact and full, submit=do_submit, lean=not full)
                submits += len(sess.forms_submitted) - before
            else:
                found, final_url, body = _static_visit(url, fetch)
        except (OSError, ValueError) as exc:
            if any(code in str(exc) for code in _NETWORK_DOWN) and not _online():
                # our connection dropped, not the site: wait for it and try this page again
                if _wait_online():
                    seen.discard(key)
                    queue.appendleft(url)
                    deadline += 60          # waiting does not use up the crawl's time budget
                    continue
            errors.append(f"{route}: {getattr(exc, 'reason', exc)}")
            continue
        visits += 1
        if progress:
            progress({"visits": visits, "queued": len(queue) + len(deferred),
                      "max_pages": max_pages, "url": url})
        ref = f"page_{visits}"
        for entry in found:
            entry["pageref"] = ref
        entries.extend(found)

        if not _in_scope(final_url, app["host"]):
            continue                    # redirected off the app
        if body is None:
            if final_url != url:
                queue.appendleft(final_url)
            continue

        page = _Collector()
        try:
            page.feed(body.decode("utf-8", errors="replace"))
        except Exception as exc:        # hostile or broken markup: skip page
            errors.append(f"{route}: could not parse HTML ({exc})")
            continue
        pages.append({"pageref": ref, "title": page.title})
        seen.add((urlsplit(final_url).scheme, urlsplit(final_url).netloc.lower(),
                  normalize_path(urlsplit(final_url).path or "/")[0]))
        snapshots.append((final_url, body))

        if checkpoint_every and len(snapshots) % checkpoint_every == 0:
            # a crash or restart later must not lose hours of crawling; a later
            # import of the same journey supersedes this one
            try:
                import_results(db, app, sess, list(entries), list(pages), list(snapshots),
                               mode=mode, journey=journey, fetch=fetch, errors=[])
            except Exception as exc:     # never lose the crawl over a failed save
                errors.append(f"checkpoint failed: {exc}")

        for href in sorted(page.links):
            try:
                target = urldefrag(urljoin(final_url, href))[0]
            except ValueError:
                continue
            if _crawlable(target, app["host"]):
                queue.append(target)

    if not entries:
        reason = errors[0] if errors else (
            "robots.txt disallows crawling" if skipped_robots else "nothing fetched")
        raise CrawlError(f"could not crawl {start}: {reason}")

    result = import_results(db, app, sess, entries, pages, snapshots, mode=mode,
                            journey=journey, fetch=fetch, errors=errors)
    result.update({"mode": mode, "pages": len(snapshots), "skipped_by_robots": skipped_robots,
                   "sitemap_urls": len(sitemap)})
    return result


def import_results(db, app, sess, entries, pages, snapshots, *, mode, journey, fetch=_fetch,
                   errors=None, role="") -> dict:
    """Turn visited pages and the session's observations into imported evidence."""
    errors = [] if errors is None else errors
    app_id, app_host = app["id"], app["host"]
    now = utcnow()
    # every page repeats the same assets and beacons; keep one of each so the
    # import cap is not used up by duplicates
    unique = {}
    for e in entries:
        unique.setdefault((e["request"]["method"], e["request"]["url"].split("?")[0],
                           e["response"]["status"]), e)
    entries = list(unique.values())
    if len(entries) > MAX_HAR_ENTRIES:
        errors.append(f"{len(entries) - MAX_HAR_ENTRIES} request(s) over the"
                      " import limit were dropped")
        entries = entries[:MAX_HAR_ENTRIES]
    # the crawled host and its www twin are both the app itself
    first_party = sorted({urlsplit(u).netloc.lower() for u, _ in snapshots})
    meta = {"journey": journey, "role": role, "captured_at": now}

    har = json.dumps({"log": {"version": "1.2", "pages": pages, "entries": entries}})
    imported = importers.confirm(db, app_id, "crawl.har", har.encode(),
                                 dict(meta, kind="har", source_label=f"site {mode}"), first_party)
    if imported["status"] == "failed":
        raise CrawlError(f"could not import results: {imported['error']}")
    for url, body in snapshots:
        host = urlsplit(url).netloc.lower()
        route = normalize_path(urlsplit(url).path or "/")[0]
        importers.confirm(db, app_id, "page.html", body,
                          dict(meta, kind="dom", journey=f"{journey} {host}{route}",
                               source_label=f"site {mode} {route}", screen_url=url), first_party)

    if sess is not None:
        doc = _recon_doc(sess, app_host, fetch)
        try:
            rec = importers.confirm(db, app_id, "recon.json", json.dumps(doc).encode(),
                                    dict(meta, kind="recon", source_label=f"recon ({mode})"),
                                    first_party)
            if rec["status"] == "failed":
                errors.append(f"recon evidence could not be imported: {rec['error']}")
        except Exception as exc:
            errors.append(f"recon evidence could not be imported: {exc}")
    return {"requests": len(entries), "errors": errors}


def _recon_doc(sess, app_host: str, fetch) -> dict:
    calls = sess.recon_calls()
    technologies = recon.fingerprint(sess.signals())
    twin = "www." + app_host.removeprefix("www.")
    hosts = {app_host, twin}
    for c in calls:
        host = urlsplit(c["origin"]).netloc
        if c["kind"] in ("app-api", "backend-api", "page") or recon.in_family(host, app_host):
            hosts.add(host)
    infra = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        for info in pool.map(recon.lookup_host, sorted(hosts)[:60]):
            info["hosting"] = recon.hosting_hint(info)
            info["headers"] = dict(sess.host_headers.get(info["host"], {}))
            if info["host"] in (app_host, twin):
                info["headers"].update(sess.main_headers)
            infra[info["host"]] = info
    return {
        "format": "vaptscoper-recon", "version": 1,
        "calls": calls, "pages": sess.pages, "technologies": technologies, "infra": infra,
        "js_endpoints": sess.js_endpoints,
        "discovery": _probe(f"https://{app_host}/", fetch, sorted(sess.source_maps)[:20]),
        "forms_submitted": sess.forms_submitted,
        "static_call_count": sess.static_calls,
    }
