"""Headless-browser surface mapping.

A Session loads pages in a real browser (JavaScript runs) and records, for
every network call: which page triggered it and in which phase (load, scroll,
interact, submit, or user in record mode). It also gathers technology signals
(allow-listed header values, cookie NAMES, JavaScript global names, markup),
endpoint names found inside scripts, and public page text.

Never stored: request/response bodies, header values outside the allow-list,
cookie values, query values, form values. JSON bodies are read only to list
their key names. Nothing is submitted unless the caller enables it."""

from __future__ import annotations

import json
import os
import re
import threading
from contextlib import contextmanager
from urllib.parse import parse_qs, urljoin, urlsplit

from . import recon
from .sanitize import normalize_path

NAV_TIMEOUT_MS = 15_000
IDLE_TIMEOUT_MS = 5_000
MAX_RENDERED_BYTES = 8 * 1024 * 1024
MAX_SCRIPTS = 150
MAX_SCRIPT_BYTES = 3 * 1024 * 1024
MAX_JSON_PROBES = 200
SIGNAL_PAGES = 6            # pages used for technology signals

_PROBE_JS = """names => {
  const hit = [];
  const w = window;
  for (const n of names) {
    try {
      if (n === '__REACT__') { if (w.__REACT_DEVTOOLS_GLOBAL_HOOK__ || document.querySelector('[data-reactroot]') ||
            Array.from(document.querySelectorAll('div')).slice(0, 200).some(e => Object.keys(e).some(k => k.startsWith('__reactContainer') || k.startsWith('__reactFiber')))) hit.push(n); }
      else if (n === '__VUE__') { if (w.__VUE__ || w.__VUE_DEVTOOLS_GLOBAL_HOOK__ || document.querySelector('[data-v-app]')) hit.push(n); }
      else if (n === '__WEBPACK__') { if (Object.keys(w).some(k => k.startsWith('webpackChunk') || k.startsWith('webpackJsonp'))) hit.push(n); }
      else if (n in w) hit.push(n);
    } catch (e) {}
  }
  return hit;
}"""

_CONTENT_JS = """() => {
  const meta = document.querySelector('meta[name="description"]');
  const heads = Array.from(document.querySelectorAll('h1, h2, h3'))
      .map(h => (h.innerText || '').replace(/\\s+/g, ' ').trim()).filter(t => t.length > 2 && t.length < 120);
  return {title: (document.title || '').slice(0, 200),
          description: meta ? (meta.content || '').slice(0, 300) : '',
          headings: Array.from(new Set(heads)).slice(0, 12)};
}"""


class BrowserUnavailable(Exception):
    pass


def _route_of(url: str) -> str:
    try:
        return normalize_path(urlsplit(url).path or "/")[0]
    except ValueError:
        return "/"


def _json_keys(value, prefix="", depth=0, out=None) -> list[str]:
    out = [] if out is None else out
    if isinstance(value, dict):
        for k, v in list(value.items())[:40]:
            name = f"{prefix}{k}"[:60]
            out.append(name)
            if depth < 1 and isinstance(v, (dict, list)):
                _json_keys(v, name + ".", depth + 1, out)
    elif isinstance(value, list) and value and depth < 2:
        _json_keys(value[0], prefix + "[].", depth + 1, out)
    return out[:60]


def _body_keys(req) -> list[str]:
    try:
        data = req.post_data
    except Exception:
        return []
    if not data or len(data) > 200_000:
        return []
    ctype = (req.headers.get("content-type") or "").lower()
    try:
        if "json" in ctype or data.lstrip().startswith(("{", "[")):
            return _json_keys(json.loads(data))
        if "x-www-form-urlencoded" in ctype:
            return sorted(parse_qs(data).keys())[:40]
    except (ValueError, TypeError):
        pass
    return []


class Session:
    def __init__(self, context, app_host: str, authenticated: bool = False):
        self.context = context
        self.app_host = app_host
        self.authenticated = authenticated
        self.phase = "load"
        self.route = "/"
        self.follow_page_url = None        # record mode: route follows page.url
        self.calls: dict = {}
        self.host_headers: dict = {}
        self.main_headers: dict = {}
        self.cookie_names: set = set()
        self.globals: set = set()
        self.urls: list = []
        self.html_samples: list = []
        self.pages: dict = {}              # route -> content dict
        self.js_endpoints: dict = {}       # value -> script url
        self.scripts_read = 0
        self.static_calls = 0
        self.json_probes = 0
        self.source_maps: set = set()
        self.forms_submitted: list = []
        self.har: list = []
        self._seen_scripts: set = set()
        self._lock = threading.Lock()

    # ---------------------------------------------------------- recording
    def attach(self, page) -> None:
        page.on("response", lambda r: self._on_response(r, page))

    def _on_response(self, r, page) -> None:
        try:
            url = r.url
            if not url.startswith(("http://", "https://")):
                return
            req = r.request
            parts = urlsplit(url)
            host, path = parts.netloc.lower(), parts.path or "/"
            mime = r.headers.get("content-type", "").split(";")[0].strip().lower()
            route = _route_of(page.url) if self.follow_page_url else self.route
            self.har.append({"request": {"method": req.method, "url": url},
                             "response": {"status": r.status, "content": {"mimeType": mime}}})
            kind = recon.classify_call(host, path, req.method, mime, self.app_host)
            if len(self.urls) < 400:
                self.urls.append(url[:300])             # technology rules match on these
            if host not in self.host_headers:
                self.host_headers[host] = recon.allowlisted_headers(r.headers)
            if kind == "static":
                self.static_calls += 1          # counted, not listed: thousands per site
                if ("javascript" in mime and self.scripts_read < MAX_SCRIPTS
                        and url not in self._seen_scripts
                        and (recon.vendor_of(host) or ("", ""))[1] not in ("tracker", "payments")):
                    self._seen_scripts.add(url)
                    self._read_script(r, url, host)
                return
            norm = normalize_path(path)[0]
            key = (route, self.phase, req.method, host, norm, r.status)
            if key not in self.calls:
                self.calls[key] = {
                    "page": route, "phase": self.phase, "method": req.method,
                    "origin": f"{parts.scheme}://{host}", "path": path, "status": r.status,
                    "mime": mime, "kind": kind,
                    "query_names": sorted(set(re.findall(r"([^=&]+)=", parts.query)))[:20],
                    "request_keys": [], "response_keys": []}
            call = self.calls[key]

            if (req.resource_type == "document" and req.frame and req.frame.parent_frame is None
                    and r.status == 200 and "html" in mime and not self.main_headers
                    and recon.in_family(host, self.app_host)):
                self.main_headers = recon.allowlisted_headers(r.headers)   # not a redirect

            if kind in ("app-api", "backend-api"):
                if not call["request_keys"] and req.method not in ("GET", "HEAD"):
                    call["request_keys"] = _body_keys(req)
                if ("json" in mime and not call["response_keys"] and r.status == 200
                        and self.json_probes < MAX_JSON_PROBES):
                    self.json_probes += 1
                    body = r.body()
                    if 0 < len(body) <= 1_000_000:
                        call["response_keys"] = _json_keys(json.loads(body))
        except Exception:
            return              # a response we cannot read must never stop the crawl

    def _read_script(self, r, url: str, host: str) -> None:
        body = r.body()
        if not body or len(body) > MAX_SCRIPT_BYTES:
            return
        self.scripts_read += 1
        text = body.decode("utf-8", errors="replace")
        for value in recon.extract_js_endpoints(text, self.app_host):
            self.js_endpoints.setdefault(value, url[:200])
        m = re.search(r"sourceMappingURL=([^\s*]+)\s*$", text[-400:])
        if m and not m.group(1).startswith("data:") and recon.in_family(host, self.app_host):
            self.source_maps.add(urljoin(url.split("?")[0], m.group(1)))

    # --------------------------------------------------------------- visits
    def visit(self, url: str, interact: bool = False, submit: bool = False, lean: bool = False):
        """Load one page. Returns (har_entries, final_url, html_bytes_or_None).
        lean=True is a quicker load (one short wait, one scroll) for pages whose
        kind has already been explored in full."""
        from playwright.sync_api import Error
        page = self.context.new_page()
        self.attach(page)
        self.route = _route_of(url)
        self.phase = "load"
        mark = len(self.har)
        html = None
        try:
            try:
                main = page.goto(url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
            except Error as exc:
                raise OSError(str(exc).splitlines()[0]) from exc
            self._settle(page, 2500 if lean else IDLE_TIMEOUT_MS)
            self.phase = "scroll"
            for _ in range(1 if lean else 3):
                try:
                    page.evaluate("window.scrollBy(0, Math.max(window.innerHeight, 600))")
                    page.wait_for_timeout(600)
                except Error:
                    break
            if not lean:
                self._settle(page)
            final_url = page.url
            content_type = main.headers.get("content-type", "") if main else ""
            is_page = bool(main and main.status == 200 and "html" in content_type)
            if is_page:
                try:
                    html = page.content().encode()[:MAX_RENDERED_BYTES]
                except Error:
                    pass
                self._collect_page(page, final_url, html)
                if interact:
                    self.phase = "interact"
                    self._interact(page, final_url)
                if submit:
                    self.phase = "submit"
                    self._submit_forms(page)
            try:
                self.cookie_names.update(c["name"] for c in self.context.cookies())
            except Error:
                pass
            return self.har[mark:], final_url, html
        finally:
            page.close()

    def _settle(self, page, timeout: int = IDLE_TIMEOUT_MS) -> None:
        from playwright.sync_api import Error
        try:
            page.wait_for_load_state("networkidle", timeout=timeout)
        except Error:
            pass            # busy pages never go idle; keep what we have

    def _collect_page(self, page, final_url: str, html) -> None:
        from playwright.sync_api import Error
        route = _route_of(final_url)
        try:
            if len(self.html_samples) < SIGNAL_PAGES and html:
                self.html_samples.append(html.decode("utf-8", errors="replace")[:400_000])
                self.globals.update(page.evaluate(_PROBE_JS, recon.JS_PROBES))
            content = page.evaluate(_CONTENT_JS)
        except Error:
            return
        if self.authenticated:
            # logged-in pages can show personal data: keep the title only
            content = {"title": "", "description": "", "headings": []}
        self.pages.setdefault(route, content)

    def _interact(self, page, start_url: str, budget: int = 6) -> None:
        from playwright.sync_api import Error
        clicked = 0
        try:
            handles = page.query_selector_all(
                "[role=tab], [aria-expanded=false], summary, button:not([type=submit]), [role=button]")
        except Error:
            return
        for h in handles[:40]:
            if clicked >= budget:
                break
            try:
                if not h.is_visible():
                    continue
                label = " ".join((h.inner_text() or h.get_attribute("aria-label") or "").split())[:60]
                role = h.get_attribute("role") or ""
                if (not label and role != "tab") or recon.UNSAFE_CLICK.search(label):
                    continue
                if h.evaluate("el => !!el.closest('form, a[href]')"):
                    continue
                h.click(timeout=1500)
                clicked += 1
                page.wait_for_timeout(600)
                self._settle(page)
                if page.url != start_url:
                    page.go_back(timeout=NAV_TIMEOUT_MS)
                    if page.url != start_url:
                        break
                page.keyboard.press("Escape")
            except Error:
                continue

    def _submit_forms(self, page, limit: int = 1) -> None:
        from playwright.sync_api import Error
        done = 0
        try:
            forms = page.query_selector_all("form")
        except Error:
            return
        for form in forms[:6]:
            if done >= limit:
                break
            try:
                if not form.is_visible():
                    continue
                action = form.get_attribute("action") or ""
                ident = " ".join([action, form.get_attribute("id") or "",
                                  form.get_attribute("class") or "",
                                  (form.inner_text() or "")[:300]])
                inputs = form.query_selector_all("input, textarea, select")
                types = {(i.get_attribute("type") or i.evaluate("e => e.tagName.toLowerCase()"))
                         for i in inputs}
                if recon.UNSAFE_FORM.search(ident) or types & {"password", "file"}:
                    continue
                names = []
                for i in inputs:
                    if not i.is_visible():
                        continue
                    kind = (i.get_attribute("type") or i.evaluate("e => e.tagName.toLowerCase()")).lower()
                    name = i.get_attribute("name") or i.get_attribute("id") or ""
                    if kind in ("hidden", "submit", "button", "image", "reset"):
                        continue
                    if kind == "select":
                        options = i.query_selector_all("option")
                        if len(options) > 1:
                            i.select_option(index=1)
                    elif kind in ("checkbox", "radio"):
                        i.check(timeout=1000)
                    else:
                        i.fill(recon.dummy_value(kind, name), timeout=1500)
                    names.append(name)
                button = form.query_selector("[type=submit], button:not([type=button])")
                if not button or not names:
                    continue
                start = page.url
                button.click(timeout=2000)
                self._settle(page)
                self.forms_submitted.append({
                    "page": self.route, "action": urlsplit(action).path or self.route,
                    "method": (form.get_attribute("method") or "GET").upper(), "fields": names[:20]})
                done += 1
                if page.url != start:
                    page.go_back(timeout=NAV_TIMEOUT_MS)
            except Error:
                continue

    # ------------------------------------------------------------- output
    def signals(self) -> dict:
        return {"headers": self.main_headers, "cookies": sorted(self.cookie_names),
                "globals": sorted(self.globals), "html": "\n".join(self.html_samples),
                "urls": self.urls}

    def recon_calls(self) -> list[dict]:
        return sorted(self.calls.values(),
                      key=lambda c: (c["page"], c["phase"], c["origin"], c["path"], c["method"]))


def _launch(p, headless: bool, proxy: str | None = None):
    """Prefer, in order: VAPTSCOPER_CHROMIUM_PATH (a browser already on the
    machine, e.g. a host's chromium-headless-shell, so nothing extra needs
    installing), then Chrome, then Playwright's own bundled Chromium."""
    from playwright.sync_api import Error
    problem = ""
    extra = {"proxy": {"server": proxy}} if proxy else {}
    attempts = []
    external = os.environ.get("VAPTSCOPER_CHROMIUM_PATH")
    if external:
        attempts.append({"executable_path": external})
    attempts += [{"channel": "chrome"}, {}]
    for options in attempts:
        try:
            return p.chromium.launch(headless=headless, **options, **extra)
        except Error as exc:
            problem = str(exc).splitlines()[0]
    raise BrowserUnavailable(f"no browser could be started: {problem}")


@contextmanager
def session(app_host: str, storage_state: str | None = None, proxy: str | None = None):
    """Yield a headless Session; storage_state is a saved login (record mode)."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise BrowserUnavailable("playwright is not installed") from exc
    with sync_playwright() as p:
        browser = _launch(p, headless=True, proxy=proxy)
        context = browser.new_context(accept_downloads=False, service_workers="block",
                                      storage_state=storage_state,
                                      ignore_https_errors=bool(proxy))   # the gateway re-signs TLS
        try:
            yield Session(context, app_host, authenticated=bool(storage_state))
        finally:
            browser.close()


def record(url: str, app_host: str, state_path: str, finished: threading.Event):
    """Open a visible browser so a person can log in and use the app. Returns
    (Session, [(url, html_bytes)]). The login is saved to state_path."""
    try:
        from playwright.sync_api import Error, sync_playwright
    except ImportError as exc:
        raise BrowserUnavailable("playwright is not installed") from exc
    snapshots: dict = {}
    with sync_playwright() as p:
        browser = _launch(p, headless=False)
        context = browser.new_context(accept_downloads=False, service_workers="block")
        rec = Session(context, app_host, authenticated=True)
        rec.phase, rec.follow_page_url = "user", True

        def watch(page):
            rec.attach(page)

            def loaded():
                try:
                    snapshots[page.url.split("#")[0]] = page.content().encode()[:MAX_RENDERED_BYTES]
                    rec._collect_page(page, page.url, snapshots[page.url.split("#")[0]])
                except Error:
                    pass
            page.on("load", lambda *_: loaded())

        context.on("page", watch)
        first = context.new_page()
        try:
            first.goto(url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
        except Error:
            pass
        while not finished.is_set() and context.pages:
            try:
                context.pages[0].wait_for_timeout(400)
            except Error:
                break
        try:
            rec.cookie_names.update(c["name"] for c in context.cookies())
            os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
            context.storage_state(path=state_path)
            os.chmod(state_path, 0o600)
        except Error:
            pass
        browser.close()
    return rec, sorted(snapshots.items())
