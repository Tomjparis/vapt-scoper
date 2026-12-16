import http.server
import json
import threading
import urllib.request

import pytest

from vaptscoper import importers, vulnscan
from vaptscoper.db import register_app


def _capture(db, app_id, calls, journey="crawl", role=""):
    doc = {"format": "vaptscoper-recon", "calls": [dict(c, page="/", phase="load") for c in calls],
          "pages": {}, "technologies": [], "infra": {}, "js_endpoints": {}, "discovery": [],
          "forms_submitted": [], "_nonce": f"{journey}|{role}|{len(calls)}|{id(calls)}"}
    content = json.dumps(doc).encode()
    meta = {"kind": "recon", "journey": journey, "role": role, "source_label": f"recon ({journey})"}
    rec = importers.confirm(db, app_id, "recon.json", content, meta, [])
    assert rec["status"] in ("imported", "duplicate"), rec
    return rec["capture_id"]


def _call(method, origin, path, query_names=(), kind="backend-api"):
    return {"method": method, "origin": origin, "path": path, "status": 200, "mime": "application/json",
           "kind": kind, "query_names": list(query_names), "request_keys": [], "response_keys": []}


def test_idor_pattern_lead_from_evidence_alone(db):
    app = register_app(db, name="t", canonical_url="https://t.example", environment="staging")
    _capture(db, app, [_call("GET", "https://api.t.example", "/v1/invoices/1001"),
                      _call("GET", "https://api.t.example", "/v1/invoices/1002")])
    leads = vulnscan._idor_leads(db, app)
    assert any("1001" in l["detail"] and "1002" in l["detail"] for l in leads)


def test_finding_ids_are_stable_across_runs_and_unique_across_findings():
    app_id = "app1"
    f1 = vulnscan._enrich({"check": "reflection", "severity": "high", "title": "x",
                          "detail": "x", "evidence": "GET http://a/b?q=1"}, app_id, None)
    f2 = vulnscan._enrich({"check": "reflection", "severity": "high", "title": "x",
                          "detail": "x", "evidence": "GET http://a/b?q=1"}, app_id, None)
    f3 = vulnscan._enrich({"check": "reflection", "severity": "high", "title": "x",
                          "detail": "x", "evidence": "GET http://a/c?q=1"}, app_id, None)
    assert f1["id"] == f2["id"] != f3["id"]
    assert f1["source"] == "tool:vaptscoper/reflection"


def test_run_refuses_without_authorisation(db):
    app = register_app(db, name="t", canonical_url="https://t.example", environment="staging")
    with pytest.raises(vulnscan.VulnScanError, match="authorisation"):
        vulnscan.run(db, app, opener=None)


def test_run_refuses_production_without_extra_confirm(db):
    app = register_app(db, name="t", canonical_url="https://t.example", environment="production")
    with pytest.raises(vulnscan.VulnScanError, match="production"):
        vulnscan.run(db, app, opener=None, confirm_authorized=True)


class VulnerableHandler(http.server.BaseHTTPRequestHandler):
    """A deliberately vulnerable local target, used only to prove detection works."""

    def _send(self, status, body, headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        from urllib.parse import urlsplit, parse_qs
        path, qs = urlsplit(self.path).path, parse_qs(urlsplit(self.path).query)
        origin = self.headers.get("Origin")
        cors = {"Access-Control-Allow-Origin": origin or "", "Access-Control-Allow-Credentials": "true"} if origin else {}
        if path == "/search":
            q = (qs.get("q") or [""])[0]
            if "'" in q:
                return self._send(200, b"SQL syntax error near '" + q.encode() + b"'", cors)
            return self._send(200, ("<html>results for " + q + "</html>").encode(), cors)
        if path == "/go":
            dest = (qs.get("next") or [""])[0]
            if dest:
                return self._send(302, b"", dict(cors, Location=dest))
            return self._send(200, b"no redirect", cors)
        if path == "/profile":
            if "session=abc" in (self.headers.get("Cookie") or ""):
                return self._send(200, b'{"name": "whoever is logged in, a longer body here"}', cors)
            return self._send(200, b'{"name": "still answers even with no cookie at all here"}', cors)
        if path == "/safe":
            return self._send(200, b"fine", cors)
        return self._send(404, b"", cors)

    def do_DELETE(self):
        self._send(200, b"deleted")      # a GET-observed endpoint that also accepts DELETE

    def log_message(self, *a):
        pass


@pytest.fixture
def vulnerable_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), VulnerableHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield port
    srv.shutdown()


def test_active_checks_detect_the_planted_issues(db, vulnerable_server, tmp_path):
    port = vulnerable_server
    app = register_app(db, name="t", canonical_url=f"http://127.0.0.1:{port}", environment="staging")
    origin = f"http://127.0.0.1:{port}"
    calls = [_call("GET", origin, "/search", ["q"]),
            _call("GET", origin, "/go", ["next"]),
            _call("GET", origin, "/profile"),
            _call("GET", origin, "/safe")]
    _capture(db, app, calls, journey="crawl (logged in)")
    session_file = tmp_path / "session.json"
    session_file.write_text(json.dumps({"cookies": [
        {"name": "session", "value": "abc", "domain": "127.0.0.1", "path": "/"}]}))

    opener = urllib.request.build_opener()
    result = vulnscan.run(db, app, opener, confirm_authorized=True, max_targets=10,
                          session_file=str(session_file))
    titles = {f["title"] for f in result.findings}
    assert "database error text in the response" in titles
    assert "open redirect" in titles
    assert "HTTP method not restricted" in titles
    assert "CORS allows any origin, with credentials" in titles
    assert "reachable without the logged-in session" in titles
    assert not any("safe" in f["evidence"] for f in result.findings)   # no false positive on the clean endpoint
    assert result.requests_sent > 0

    md = vulnscan.render_markdown(result, "t")
    assert "CRITICAL" in md and "verify" in md.lower()
    for f in result.findings:
        assert f["severity"] in vulnscan.SEVERITIES
        assert f["confidence"] in vulnscan.CONFIDENCES
        assert f["id"].startswith("vaptscoper:") and f["source"] == f"tool:vaptscoper/{f['check']}"
        assert f["target"].get("origin") == origin


def test_cross_role_access_is_detected_with_two_real_sessions(db, vulnerable_server, tmp_path):
    port = vulnerable_server
    app = register_app(db, name="t", canonical_url=f"http://127.0.0.1:{port}", environment="staging")
    origin = f"http://127.0.0.1:{port}"
    _capture(db, app, [_call("GET", origin, "/profile")], journey="crawl (logged in)")

    def session(cookie_value):
        p = tmp_path / f"{cookie_value}.json"
        p.write_text(json.dumps({"cookies": [
            {"name": "session", "value": cookie_value, "domain": "127.0.0.1", "path": "/"}]}))
        return str(p)

    opener = urllib.request.build_opener()
    result = vulnscan.run(db, app, opener, confirm_authorized=True, max_targets=10,
                          session_file=session("abc"), role="admin",
                          compare_session_file=session("someone-else"), compare_role="viewer")
    cross = [f for f in result.findings if f["check"] == "cross_role"]
    assert cross and "viewer" in cross[0]["detail"] and "admin" in cross[0]["detail"]
    assert cross[0]["severity"] == "high" and cross[0]["confidence"] == "confirmed"


def test_cross_role_check_is_skipped_without_a_second_role(db, vulnerable_server, tmp_path):
    port = vulnerable_server
    app = register_app(db, name="t", canonical_url=f"http://127.0.0.1:{port}", environment="staging")
    origin = f"http://127.0.0.1:{port}"
    _capture(db, app, [_call("GET", origin, "/profile")], journey="crawl (logged in)")
    session_file = tmp_path / "s.json"
    session_file.write_text(json.dumps({"cookies": [
        {"name": "session", "value": "abc", "domain": "127.0.0.1", "path": "/"}]}))

    opener = urllib.request.build_opener()
    result = vulnscan.run(db, app, opener, confirm_authorized=True, max_targets=10,
                          session_file=str(session_file))
    assert not any(f["check"] == "cross_role" for f in result.findings)


def test_reflection_check_flags_unencoded_marker(db, vulnerable_server):
    port = vulnerable_server
    app = register_app(db, name="t", canonical_url=f"http://127.0.0.1:{port}", environment="staging")
    origin = f"http://127.0.0.1:{port}"
    _capture(db, app, [_call("GET", origin, "/search", ["q"])])
    opener = urllib.request.build_opener()
    result = vulnscan.run(db, app, opener, confirm_authorized=True, max_targets=10)
    assert any(f["check"] == "reflection" for f in result.findings)
