import json

from vaptscoper import importers, recon, reports

HOST = "expenses.internal.example.com"


def test_classify_calls():
    c = recon.classify_call
    assert c(HOST, "/static/app.js", "GET", "", HOST) == "static"
    assert c("www.google-analytics.com", "/collect", "POST", "", HOST) == "tracker"
    assert c("js.stripe.com", "/v3", "GET", "", HOST) == "vendor"
    assert c(HOST, "/api/claims", "GET", "application/json", HOST) == "app-api"
    assert c("api.partner-backend.io", "/v1/claims", "GET", "application/json", HOST) == "backend-api"
    assert c(HOST, "/about", "GET", "text/html", HOST) == "page"


def test_fingerprint_uses_headers_cookies_globals_and_urls():
    found = {t["name"] for t in recon.fingerprint({
        "headers": {"server": "nginx/1.25", "via": "1.1 abc.cloudfront.net (CloudFront)"},
        "cookies": ["JSESSIONID", "_ga"], "globals": ["__NEXT_DATA__"],
        "html": '<meta name="generator" content="Hugo 0.1">',
        "urls": ["https://x.example/_next/static/chunks/main.js"]})}
    assert {"nginx", "AWS CloudFront", "Java (servlet)", "Google Analytics", "Next.js"} <= found
    assert "Hugo 0.1" in found


def test_only_allowlisted_headers_survive():
    kept = recon.allowlisted_headers({"Server": "nginx", "Set-Cookie": "sid=SECRET",
                                      "Authorization": "Bearer SECRET",
                                      "Strict-Transport-Security": "max-age=1"})
    assert kept == {"server": "nginx", "strict-transport-security": "present"}


def test_js_endpoint_extraction():
    js = 'fetch("/api/v2/claims");const u="https://api.other.io/v1/x";var s="/static/a.png"'
    found = recon.extract_js_endpoints(js, HOST)
    assert "/api/v2/claims" in found and "https://api.other.io/v1/x" in found
    assert "/static/a.png" not in found


DOC = {
    "format": "vaptscoper-recon", "version": 1,
    "calls": [
        {"page": "/claims", "phase": "load", "method": "GET", "origin": f"https://{HOST}",
         "path": "/api/claims", "status": 200, "mime": "application/json",
         "response_keys": ["items", "total"], "request_keys": [],
         "query_names": ["page"]},
        {"page": "/claims", "phase": "interact", "method": "POST", "origin": f"https://{HOST}",
         "path": "/api/claims/123456/approve", "status": 200, "mime": "application/json",
         "request_keys": ["comment"], "response_keys": []},
        {"page": "/claims", "phase": "load", "method": "POST",
         "origin": "https://www.google-analytics.com", "path": "/collect", "status": 204},
    ],
    "pages": {"/claims": {"title": "Claims", "description": "Review claims",
                          "headings": ["Pending claims"]}},
    "technologies": [{"name": "nginx", "category": "Web server",
                      "evidence": ["header server: nginx"]}],
    "infra": {HOST: {"ips": ["10.0.0.1"], "cnames": [], "hosting": "AWS",
                     "tls": {"issuer": "Acme CA", "not_after": "2027", "sans": ["a.example.com"]},
                     "headers": {"server": "nginx"}}},
    "js_endpoints": {"/api/claims": "app.js", "/api/export/all": "app.js"},
    "discovery": [{"path": "/openapi.json", "status": 200, "note": "OpenAPI document"}],
    "forms_submitted": [],
    "evil": "<script>alert(1)</script>",
}


def test_recon_import_builds_page_to_api_map_and_report(db, app_id):
    meta = {"kind": "recon", "journey": "crawl", "role": "", "captured_at": "2026-12-10T00:00:00Z",
            "source_label": "test"}
    res = importers.confirm(db, app_id, "recon.json", json.dumps(DOC).encode(), meta, [HOST])
    assert res["status"] == "imported"

    from vaptscoper.analysis import build_snapshot
    rc = build_snapshot(db, app_id)["recon"]
    approve = next(a for a in rc["apis"] if a["path"].endswith("/approve"))
    assert approve["phases"] == ["interact"] and approve["pages"] == ["/claims"]
    assert "{id}" in approve["path"]                      # identifier normalized
    assert [v["vendor"] for v in rc["vendors"]] == ["Google Analytics"]
    seen = {j["value"]: j["seen_firing"] for j in rc["js_endpoints"]}
    assert seen == {"/api/claims": True, "/api/export/all": False}

    text = reports.render_report(build_snapshot(db, app_id))
    for heading in ("## 2. What the application is for", "## 3. Technology stack",
                    "## 4. Backend servers & infrastructure", "## 5. API catalogue",
                    "## 7. Third-party services", "## 8. Endpoints named in JavaScript"):
        assert heading in text, heading
    assert "MISSING" in text                              # security headers not seen
    assert "<script>" not in text


def test_recon_import_rejects_other_json(db, app_id):
    res = importers.confirm(db, app_id, "x.json", b'{"hello": 1}',
                            {"kind": "recon", "journey": "x"}, [])
    assert res["status"] == "failed"


def test_probe_ignores_catch_all_pages_and_fake_source_maps():
    from vaptscoper.crawler import _probe

    def spa(url):                      # a single-page app answers 200 + HTML to everything
        return 200, "text/html", None, b"<html><body>app</body></html>"

    assert _probe("https://x.example/", spa, ["https://x.example/a.js.map"]) == []

    def real(url):
        if url.endswith("openapi.json"):
            return 200, "application/json", None, b'{"openapi": "3.0.0"}'
        if url.endswith(".map"):
            return 200, "application/json", None, b'{"version":3,"mappings":"AAAA"}'
        return 404, "text/html", None, b""

    found = {d["path"] for d in _probe("https://x.example/", real, ["https://x.example/a.js.map"])}
    assert found == {"/openapi.json", "/a.js.map"}


def test_html_report_is_self_contained_escaped_and_lists_observations(db, app_id):
    from vaptscoper import htmlreport
    from vaptscoper.analysis import build_snapshot

    doc = json.loads(json.dumps(DOC))
    doc["pages"]["/claims"]["title"] = "<img src=x onerror=alert(1)>"
    doc["discovery"].append({"path": "/a.js.map", "status": 200, "note": "source map is publicly readable"})
    importers.confirm(db, app_id, "r.json", json.dumps(doc).encode(),
                      {"kind": "recon", "journey": "crawl", "captured_at": "2026-12-10T00:00:00Z"}, [HOST])
    snap = build_snapshot(db, app_id)
    page = htmlreport.render(snap)
    assert "<img src=x" not in page and "&lt;img src=x" in page
    assert "source map(s) are publicly readable" in page
    assert "<svg" in page and "http://" not in page.replace("http://www.w3.org/2000/svg", "")
    assert "https://cdn" not in page and "<link" not in page
    ai = {"model": "m", "executive_summary": "It does X.", "how_the_site_works": "Y",
          "user_types": ["staff"], "flows": [], "test_priorities": [], "open_questions": []}
    assert "It does X." in htmlreport.render(snap, ai)


def test_route_signature_groups_pages_of_the_same_kind():
    sig = recon.route_signature
    assert sig("/acca") == sig("/bcom") == ("top",)
    assert sig("/acca/batches") == sig("/bcom/batches")
    assert sig("/acca/batches") != sig("/acca/exams")
    assert sig("/batches/physics-class-12-jee-2027") == sig("/batches/chemistry-neet-2027-live")
    assert sig("/claims/12345") == sig("/claims/99")


def _snap(db, app_id, doc):
    from vaptscoper.analysis import build_snapshot
    importers.confirm(db, app_id, "r.json", json.dumps(doc).encode(),
                      {"kind": "recon", "journey": "crawl", "captured_at": f"2026-12-{len(json.dumps(doc)) % 20 + 10}T00:00:00Z"}, [HOST])
    return build_snapshot(db, app_id)


def test_changes_between_crawls_and_generated_openapi(db, app_id):
    from vaptscoper import changes, openapi_gen

    before = _snap(db, app_id, DOC)
    doc2 = json.loads(json.dumps(DOC))
    doc2["calls"].append({"page": "/claims", "phase": "scroll", "method": "GET",
                          "origin": f"https://{HOST}", "path": "/api/export", "status": 200,
                          "mime": "application/json", "response_keys": ["data.rows[].id"]})
    doc2["technologies"].append({"name": "Redis", "category": "Cache", "evidence": ["header"]})
    after = _snap(db, app_id, doc2)

    diff = {d["what"]: d for d in changes.compare(after, before)}
    assert diff["APIs"]["added"] == [f"GET {HOST}/api/export"]
    assert diff["technologies"]["added"] == ["Redis"]
    assert "not confirmed removals" in "\n".join(changes.render_markdown(after, before))

    spec = openapi_gen.build(after)
    op = spec["paths"]["/api/export"]["get"]
    rows = op["responses"]["200"]["content"]["application/json"]["schema"]
    assert rows["properties"]["data"]["properties"]["rows"]["type"] == "array"
    assert "id" in rows["properties"]["data"]["properties"]["rows"]["items"]["properties"]
    assert op["x-triggered-when"] == ["scroll"]


def test_slug_with_long_number_is_normalized_and_stable():
    from vaptscoper.sanitize import normalize_path
    path, amb = normalize_path("/v3/pathshala/center/kota-vidyapeeth-072989/details")
    assert path == "/v3/pathshala/center/{id}/details" and not amb
    assert normalize_path(path)[0] == path                 # idempotent
    assert normalize_path("/plan-2027/x")[0] == "/plan-2027/x"   # 4 digits: left alone


def test_crawl_waits_for_the_network_instead_of_dropping_pages(db, monkeypatch):
    from vaptscoper import crawler
    from vaptscoper.db import register_app

    app_id = register_app(db, name="s", canonical_url="https://s.example", environment="staging")
    state = {"down": True, "calls": 0}
    monkeypatch.setattr(crawler, "_online", lambda: not state["down"])

    def back(limit=900.0):
        state["down"] = False
        return True

    monkeypatch.setattr(crawler, "_wait_online", back)

    def fetch(url):
        if url.endswith("/") and state["down"]:
            raise OSError("net::ERR_INTERNET_DISCONNECTED")
        if url.endswith("/"):
            state["calls"] += 1
            return 200, "text/html", None, b"<title>Home</title>"
        return 404, "text/html", None, b""

    result = crawler.crawl(db, app_id, delay=0, fetch=fetch, use_browser=False)
    assert result["pages"] == 1 and state["calls"] >= 1
