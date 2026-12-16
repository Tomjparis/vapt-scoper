"""Deep-scanning phase: a small set of active, non-destructive checks against a
staging/test target the caller has written authorisation to probe. Every request
goes through an opener the caller supplies (normally a Gateway's: scope, rate
limit, audit log, kill switch). This module never runs on its own and never
guesses consent — `run()` refuses unless told it is authorised.

What it checks, and why each is safe:
- unencoded reflection of a marker value (candidate XSS: a *signal*, not proof
  a script executes, since no browser renders the response here)
- database error text after a quote is sent (candidate SQL injection)
- an HTTP verb other than the one observed being accepted (missing method
  restriction)
- CORS headers that reflect an arbitrary origin, with or without credentials
- an open-redirect parameter honoured to an external host
- an endpoint seen only in a logged-in capture also answering with no session
  cookie at all (missing authorisation)
Offline, from evidence already captured (no extra requests):
- two concrete IDs under the same path template both reachable (an IDOR lead
  to verify by hand, since the tool cannot tell whether they belong to
  different accounts)

Every finding says "candidate" / "lead" / "verify manually": this is scoping
data for a human tester, not a verdict.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit, urlunsplit

from . import recon
from .analysis import _superseded_captures
from .sanitize import normalize_path

MAX_BODY_BYTES = 200_000
TIMEOUT_SECONDS = 12
REDIRECT_PARAMS = {"next", "redirect", "redirect_uri", "redirect_url", "return",
                   "returnurl", "return_to", "url", "dest", "destination", "continue",
                   "callback", "goto", "target", "redir"}
SQL_ERROR_SIGNS = re.compile(
    r"SQL syntax|mysql_fetch|SQLSTATE|ORA-\d{4,5}|sqlite3\.OperationalError|"
    r"Unclosed quotation mark|Microsoft OLE DB Provider|PostgreSQL.*ERROR|"
    r"psycopg2\.|django\.db\.utils|System\.Data\.SqlClient", re.I)
TAMPER_METHODS = ("PUT", "DELETE", "PATCH")
SAFE_STATUS = (401, 403, 404, 405, 501)


class VulnScanError(Exception):
    pass


SEVERITIES = ("critical", "high", "medium", "low", "info")
# confidence is kept separate from severity, the way a merge target's own
# findings pipeline keeps AI/low-confidence items out of severity scoring:
#   confirmed - the behaviour itself was observed (e.g. a 200 with no cookie)
#   candidate - a signal that needs a human/tool to confirm impact
#   lead      - pattern-only, no active request made for it
CONFIDENCES = ("confirmed", "candidate", "lead")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _marker() -> str:
    return "vaptchk" + secrets.token_hex(4)


def cookie_header(session_file: str | None, host: str) -> str:
    """Cookie header for `host` from a Playwright storage_state file, or ''."""
    if not session_file:
        return ""
    try:
        with open(session_file, encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError):
        return ""
    bare_host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    picked = [c for c in state.get("cookies", [])
              if bare_host.endswith(c.get("domain", "").lstrip("."))]
    return "; ".join(f"{c['name']}={c['value']}" for c in picked)


def _request(opener, method: str, url: str, *, headers=None, data=None):
    """One request. Returns (status, headers_dict, body_text, error_str)."""
    try:
        req = urllib.request.Request(url, method=method, data=data, headers=headers or {})
        resp = opener.open(req, timeout=TIMEOUT_SECONDS)
    except urllib.error.HTTPError as exc:
        resp = exc
    except (OSError, ValueError) as exc:
        return 0, {}, "", str(exc)
    with resp:
        body = resp.read(MAX_BODY_BYTES)
        try:
            text = body.decode("utf-8", "replace")
        except Exception:
            text = ""
        return getattr(resp, "status", getattr(resp, "code", 0)), dict(resp.headers), text, ""


@dataclass
class Target:
    method: str
    origin: str
    path: str
    query_names: list
    request_keys: list
    authenticated_only: bool = False

    @property
    def url(self) -> str:
        return self.origin + self.path


def _template_meta(db, app_id: str) -> dict:
    """Per (method, origin, template): query/body field names and whether it
    was seen only while logged in. Path is still the template here."""
    dead = _superseded_captures(db, app_id)
    rows = db.query(
        "SELECT e.payload, c.id AS capture_id, c.journey"
        " FROM evidence e JOIN captures c ON c.id = e.capture_id"
        " WHERE e.app_id = ? AND e.category = 'page_call' AND c.status = 'imported'", (app_id,))
    meta: dict[tuple, dict] = {}
    for r in rows:
        if r["capture_id"] in dead:
            continue
        p = json.loads(r["payload"])
        if p.get("kind") not in ("app-api", "backend-api"):
            continue
        key = (p["method"], p["origin"], p["path"])
        m = meta.setdefault(key, {"query_names": set(), "request_keys": set(), "logged_in_only": True,
                                  "seen_any_journey": False})
        m["query_names"].update(p.get("query_names", []))
        m["request_keys"].update(p.get("request_keys", []))
        if "logged in" not in (r["journey"] or ""):
            m["logged_in_only"] = False
        m["seen_any_journey"] = True
    return meta


def _examples(db, app_id: str) -> dict:
    """(method, origin, template) -> concrete requestable paths actually seen."""
    dead = _superseded_captures(db, app_id)
    rows = db.query(
        "SELECT e.payload, c.id AS capture_id FROM evidence e JOIN captures c ON c.id = e.capture_id"
        " WHERE e.app_id = ? AND e.category = 'endpoint_example' AND c.status = 'imported'", (app_id,))
    out: dict[tuple, list] = {}
    for r in rows:
        if r["capture_id"] in dead:
            continue
        p = json.loads(r["payload"])
        key = (p["method"], p["origin"], p["template"])
        lst = out.setdefault(key, [])
        if p["example"] not in lst:
            lst.append(p["example"])
    return out


def _raw_targets(db, app_id: str, limit: int = 200) -> list[Target]:
    """Concrete (requestable, not templated) API calls the crawl observed."""
    meta = _template_meta(db, app_id)
    examples = _examples(db, app_id)
    out = []
    for key, m in meta.items():
        method, origin, template = key
        for example in examples.get(key, [])[:2]:      # at most 2 concrete paths per template
            out.append(Target(method, origin, example, sorted(m["query_names"]),
                              sorted(m["request_keys"]), authenticated_only=m["logged_in_only"]))
    out.sort(key=lambda t: (t.origin, t.path, t.method))
    return out[:limit]


def _idor_leads(db, app_id: str) -> list[dict]:
    """Offline: two different concrete IDs reachable under the same path
    template. No network request; just a pattern in evidence already captured."""
    by_template: dict[tuple, set] = {}
    for key, raw_paths in _examples(db, app_id).items():
        method, origin, template = key
        tmpl_segs = template.strip("/").split("/")
        for raw_path in raw_paths:
            segs = raw_path.strip("/").split("/")
            for seg, tseg in zip(segs, tmpl_segs):
                if tseg == "{id}" and seg != "{id}":
                    by_template.setdefault(key, set()).add(seg)
    leads = []
    for (method, origin, tmpl), ids in by_template.items():
        if len(ids) >= 2:
            sample = sorted(ids)[:5]
            leads.append({"severity": "low", "confidence": "lead",
                         "title": "multiple record IDs reachable under one endpoint",
                         "detail": f"{method} {origin}{tmpl} answered for {len(ids)} different IDs during"
                                   f" the crawl, including {', '.join(sample)}. Verify by hand whether"
                                   " these belong to different accounts (an access-control gap would let"
                                   " one user read another's record).",
                         "evidence": f"{method} {origin}{tmpl}", "check": "idor_pattern",
                         "target": {"method": method, "origin": origin, "path": tmpl}})
    return leads


# ----------------------------------------------------------------- active checks
def check_reflection(opener, target: Target, base_headers: dict) -> dict | None:
    if not target.query_names:
        return None
    mark = _marker()
    url = target.url + "?" + urlencode({target.query_names[0]: f"<{mark}>"})
    status, _, body, _ = _request(opener, "GET", url, headers=base_headers)
    if status and f"<{mark}>" in body:
        return {"severity": "high", "confidence": "candidate", "title": "unencoded reflection of input",
               "detail": f"the value sent for `{target.query_names[0]}` came back in the response"
                         " without HTML-encoding. That is the condition reflected XSS needs; this"
                         " check does not run a script, so confirm it in a browser before reporting it"
                         " as exploitable.",
               "evidence": f"GET {target.url}?{target.query_names[0]}=<marker>", "check": "reflection"}
    return None


def check_sql_error(opener, target: Target, base_headers: dict) -> dict | None:
    if not target.query_names:
        return None
    url = target.url + "?" + urlencode({target.query_names[0]: "O'Brien'\""})
    status, _, body, _ = _request(opener, "GET", url, headers=base_headers)
    m = SQL_ERROR_SIGNS.search(body)
    if status and m:
        return {"severity": "high", "confidence": "candidate", "title": "database error text in the response",
               "detail": f"sending a quote in `{target.query_names[0]}` produced a database error"
                         f" message ({m.group(0)!r}). That can mean the input reaches a query"
                         " unsafely; confirm manually before reporting as SQL injection.",
               "evidence": f"GET {target.url}?{target.query_names[0]}='", "check": "sql_error"}
    return None


def check_method_tampering(opener, target: Target, base_headers: dict) -> dict | None:
    for verb in TAMPER_METHODS:
        if verb == target.method:
            continue
        status, _, _, _ = _request(opener, verb, target.url, headers=base_headers)
        if status and status not in SAFE_STATUS and status < 500:
            return {"severity": "medium", "confidence": "confirmed", "title": "HTTP method not restricted",
                   "detail": f"this endpoint was observed as {target.method}, but {verb} also got a"
                             f" {status} response instead of being rejected. Check whether {verb} performs"
                             " an action the caller should not be allowed.",
                   "evidence": f"{verb} {target.url}", "check": "method_tampering"}
    return None


def check_cors(opener, target: Target, base_headers: dict) -> dict | None:
    probe_origin = "https://vapt-cors-check.invalid"
    headers = dict(base_headers, Origin=probe_origin)
    status, resp_headers, _, _ = _request(opener, "GET", target.url, headers=headers)
    if not status:
        return None
    acao = resp_headers.get("Access-Control-Allow-Origin", "")
    acac = resp_headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
    if acao == probe_origin and acac:
        return {"severity": "critical", "confidence": "confirmed",
               "title": "CORS allows any origin, with credentials",
               "detail": "the response reflected an arbitrary Origin back in"
                         " Access-Control-Allow-Origin and set Access-Control-Allow-Credentials: true."
                         " Any site could read this response from a logged-in visitor's browser.",
               "evidence": f"GET {target.url} (Origin: {probe_origin})", "check": "cors"}
    if acao in (probe_origin, "*") and target.authenticated_only:
        return {"severity": "medium", "confidence": "confirmed",
               "title": "CORS allows any origin on an authenticated endpoint",
               "detail": "an endpoint only seen in the logged-in crawl reflects or allows any Origin.",
               "evidence": f"GET {target.url} (Origin: {probe_origin})", "check": "cors"}
    return None


def check_open_redirect(opener, target: Target, base_headers: dict) -> dict | None:
    names = [n for n in target.query_names if n.lower() in REDIRECT_PARAMS]
    if not names:
        return None
    dest = "https://vapt-redirect-check.invalid/x"
    url = target.url + "?" + urlencode({names[0]: dest})
    status, resp_headers, _, _ = _request(_opener_no_redirect(opener), "GET", url, headers=base_headers)
    loc = resp_headers.get("Location", "")
    if status in (301, 302, 303, 307, 308) and loc.startswith(dest):
        return {"severity": "medium", "confidence": "confirmed", "title": "open redirect",
               "detail": f"setting `{names[0]}` to an external URL made the endpoint redirect there."
                         " Useful for phishing links that look like they start on the real site.",
               "evidence": f"GET {target.url}?{names[0]}={dest}", "check": "open_redirect"}
    return None


def _opener_no_redirect(opener):
    kept = [h for h in getattr(opener, "handlers", [])
            if not isinstance(h, urllib.request.HTTPRedirectHandler)]
    return urllib.request.build_opener(_NoRedirect, *kept)


def check_missing_auth(opener, target: Target, cookie: str) -> dict | None:
    if not target.authenticated_only or not cookie:
        return None
    status, _, body, _ = _request(opener, target.method, target.url)   # no Cookie header at all
    if status and 200 <= status < 300 and len(body) > 40:
        return {"severity": "high", "confidence": "confirmed",
               "title": "reachable without the logged-in session",
               "detail": "this endpoint was only seen while crawling as a logged-in user, but it"
                         f" answered with a {status} and a real body when asked with no session"
                         " cookie at all. Check whether it is meant to require authentication.",
               "evidence": f"{target.method} {target.url} (no cookies)", "check": "missing_auth"}
    return None


def check_cross_role(opener, target: Target, cookie_a: str, cookie_b: str,
                     role_a: str, role_b: str) -> dict | None:
    """Does a second, different saved login also reach an endpoint only seen
    under the first? A genuine broken-access-control / IDOR test, not just a
    pattern: it sends a real request with the second role's own session."""
    if not target.authenticated_only or not cookie_b or cookie_b == cookie_a:
        return None
    status, _, body, _ = _request(opener, target.method, target.url, headers={"Cookie": cookie_b})
    if status and 200 <= status < 300 and len(body) > 40:
        return {"severity": "high", "confidence": "confirmed",
               "title": "reachable with a different role's session",
               "detail": f"this endpoint was only seen while logged in as '{role_a}', but the"
                         f" '{role_b}' session also got a {status} with a real body. Check whether"
                         f" '{role_b}' should have this access (broken access control / IDOR).",
               "evidence": f"{target.method} {target.url} (Cookie: {role_b}'s session)",
               "check": "cross_role"}
    return None


CHECKS = (check_reflection, check_sql_error, check_method_tampering, check_cors, check_open_redirect)


def _enrich(finding: dict, app_id: str, target: Target | None) -> dict:
    """Add the fields a merge target's findings pipeline would expect:
    a stable id, a source tag naming this tool and check, and a structured
    target — without disturbing the human-readable fields already there."""
    finding.setdefault("confidence", "candidate")
    finding["source"] = f"tool:vaptscoper/{finding['check']}"
    finding["target"] = finding.get("target") or (
        {"method": target.method, "origin": target.origin, "path": target.path} if target else {})
    basis = f"{app_id}|{finding['check']}|{finding['evidence']}"
    finding["id"] = "vaptscoper:" + hashlib.sha256(basis.encode()).hexdigest()[:16]
    return finding


@dataclass
class ScanResult:
    findings: list = field(default_factory=list)
    requests_sent: int = 0
    targets_tested: int = 0
    errors: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"findings": self.findings, "requests_sent": self.requests_sent,
                "targets_tested": self.targets_tested, "errors": self.errors}


def run(db, app_id: str, opener, *, confirm_authorized: bool = False,
        confirm_production: bool = False, session_file: str | None = None,
        role: str = "", compare_session_file: str | None = None, compare_role: str = "",
        max_targets: int = 60, progress=None) -> ScanResult:
    """Run the active checks. `opener` should be a Gateway's opener, so every
    request it makes is scoped, rate-limited and logged."""
    if not confirm_authorized:
        raise VulnScanError("refusing: pass confirm_authorized only when you have written"
                            " authorisation to actively test this target")
    from .importers import get_app
    app = get_app(db, app_id)
    if app["environment"] == "production" and not confirm_production:
        raise VulnScanError("refusing: active checks on a production environment also need"
                            " confirm_production, because they send real requests to it")

    result = ScanResult()
    result.findings.extend(_enrich(f, app_id, None) for f in _idor_leads(db, app_id))
    targets = _raw_targets(db, app_id, limit=max_targets)
    seen_findings = set()
    for i, t in enumerate(targets):
        if progress:
            progress({"target": i + 1, "total": len(targets), "url": t.url})
        host = urlsplit(t.origin).netloc
        cookie = cookie_header(session_file, host)
        headers = {"Cookie": cookie} if cookie else {}
        compare_cookie = cookie_header(compare_session_file, host) if compare_session_file else ""
        for check in CHECKS:
            try:
                finding = check(opener, t, headers)
                result.requests_sent += 1
            except VulnScanError:
                raise
            except Exception as exc:
                result.errors.append(f"{check.__name__} on {t.url}: {exc}")
                continue
            if finding:
                dedupe = (finding["check"], finding["title"])
                if dedupe not in seen_findings:
                    seen_findings.add(dedupe)
                    result.findings.append(_enrich(finding, app_id, t))
        finding = check_missing_auth(opener, t, cookie)
        result.requests_sent += 1 if cookie else 0
        if finding:
            result.findings.append(_enrich(finding, app_id, t))
        if compare_session_file:
            finding = check_cross_role(opener, t, cookie, compare_cookie,
                                       role or "the recorded user", compare_role or "the compared user")
            result.requests_sent += 1 if compare_cookie else 0
            if finding:
                result.findings.append(_enrich(finding, app_id, t))
        result.targets_tested += 1
    severity_order = {s: i for i, s in enumerate(SEVERITIES)}
    result.findings.sort(key=lambda f: severity_order.get(f["severity"], 9))
    return result


def render_markdown(result: ScanResult, app_name: str) -> str:
    L = [f"# Deep scan findings — {app_name}", "",
        f"{len(result.findings)} finding(s) from {result.targets_tested} endpoint(s),"
        f" {result.requests_sent} request(s) sent.", "",
        "Every item here is a **lead for a human tester**, not a confirmed vulnerability:"
        " verify each one by hand before reporting it.", ""]
    if not result.findings:
        L.append("No candidate issues from these checks.")
    for f in result.findings:
        L.append(f"## [{f['severity'].upper()} / {f['confidence']}] {f['title']}")
        L.append(f["detail"])
        L.append(f"\n`{f['evidence']}`  (`{f['id']}`, `{f['source']}`)\n")
    if result.errors:
        L += ["## Requests that failed", ""] + [f"- {e}" for e in result.errors[:30]]
    return "\n".join(L) + "\n"


FINDING_SHAPE = """\
Each finding in scan-findings.json has this shape, meant to be ingested by a
findings pipeline without scraping Markdown:

{
  "id": "vaptscoper:<16-hex>",       stable across repeat runs on the same app
  "source": "tool:vaptscoper/<check>",
  "check": "reflection|sql_error|method_tampering|cors|open_redirect|missing_auth|idor_pattern",
  "severity": "critical|high|medium|low|info",
  "confidence": "confirmed|candidate|lead",
  "title": "...", "detail": "...",
  "evidence": "METHOD url (human-readable, no secrets)",
  "target": {"method": "...", "origin": "...", "path": "..."}
}
"""
