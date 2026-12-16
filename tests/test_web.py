import io
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vaptscoper.web import create_app

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "expenseflow"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = create_app(str(tmp_path / "web.db"))
    return TestClient(app)


def _register(client, name="ExpenseFlow", url="https://expenses.internal.example.com",
              owner="FinEng"):
    r = client.post("/apps/new", data={
        "name": name, "canonical_url": url, "environment": "staging",
        "owner_team": owner, "roles": "submitter, manager",
        "scope_note": "In scope: web+API."}, follow_redirects=False)
    assert r.status_code == 303
    return r.headers["location"].rsplit("/", 1)[-1]


def _import(client, app_id, path, kind, journey="", role="", screen_url=""):
    data = {"kind": kind, "journey": journey, "role": role,
            "captured_at": "2026-12-01T10:00:00Z", "source_label": Path(path).name,
            "screen_url": screen_url}
    with open(FIXTURES / path, "rb") as fh:
        r = client.post(f"/apps/{app_id}/import/preview", data=data,
                        files={"file": (Path(path).name, fh, "application/octet-stream")})
    assert r.status_code == 200
    token = r.text.split('name="token" value="')[1].split('"')[0]
    hosts = ["assets.expenses.internal.example.com"]
    r = client.post(f"/apps/{app_id}/import/confirm",
                    data={"token": token, "first_party_hosts": hosts},
                    follow_redirects=False)
    assert r.status_code == 303


def test_ui_flow_register_import_explore_report_compare(client):
    app_id = _register(client)
    assert app_id
    r = client.get("/")
    assert "ExpenseFlow" in r.text

    _import(client, app_id, "dom/claim-form.html", "dom", "submit claim", "submitter",
            "https://expenses.internal.example.com/claims/new")
    _import(client, app_id, "openapi/openapi.yaml", "openapi")
    _import(client, app_id, "notes/owner-notes.yaml", "notes")
    _import(client, app_id, "har/submitter.har", "har", "submit claim", "submitter")
    _import(client, app_id, "har/manager_baseline.har", "har", "approve claim",
            "manager")

    r = client.get(f"/apps/{app_id}")
    assert r.status_code == 200
    assert "/api/v1/claims/{claimId}/approve" in r.text
    assert "Submit expense claim" in r.text

    r = client.post(f"/apps/{app_id}/reports/generate", follow_redirects=False)
    assert r.status_code == 303
    r = client.get(f"/apps/{app_id}/reports/1")
    assert "report.md" in r.text
    r = client.get(f"/apps/{app_id}/reports/1/artifact/report.md")
    assert "Executive brief" in r.text
    r = client.get(f"/apps/{app_id}/reports/1/download")
    assert r.status_code == 200 and r.headers["content-type"] == "application/zip"

    _import(client, app_id, "har/manager_update.har", "har", "approve claim",
            "manager")
    r = client.post(f"/apps/{app_id}/reports/generate", follow_redirects=False)
    r = client.get(f"/apps/{app_id}/compare")
    assert "escalate" in r.text
    assert "NOT a confirmed removal" in r.text


def test_ui_escapes_imported_markup(client):
    app_id = _register(client, name="<script>alert('appname')</script>")
    r = client.get("/")
    assert "<script>alert('appname')</script>" not in r.text
    assert "&lt;script&gt;" in r.text

    data = {"kind": "dom", "journey": "<b>boldjourney</b>", "role": "submitter",
            "captured_at": "", "source_label": "x.html",
            "screen_url": "https://expenses.internal.example.com/login"}
    with open(FIXTURES / "dom/login.html", "rb") as fh:
        r = client.post(f"/apps/{app_id}/import/preview", data=data,
                        files={"file": ("login.html", fh, "text/html")})
    assert r.status_code == 200
    assert "<b>boldjourney</b>" not in r.text


def test_portfolio_filters(client):
    _register(client)
    _register(client, name="OtherApp", url="https://other.example.com",
              owner="OtherTeam")
    r = client.get("/", params={"owner": "fineng"})
    assert "ExpenseFlow" in r.text and "OtherApp" not in r.text
    r = client.get("/", params={"baseline": "no"})
    assert "ExpenseFlow" in r.text
    r = client.get("/", params={"baseline": "yes"})
    assert "ExpenseFlow" not in r.text


def test_failed_preview_reports_error_without_side_effects(client):
    app_id = _register(client)
    r = client.post(f"/apps/{app_id}/import/preview",
                    data={"kind": "har", "journey": "", "role": "",
                          "captured_at": "", "source_label": "", "screen_url": ""},
                    files={"file": ("bad.har", io.BytesIO(b"not json"), "text/plain")})
    assert r.status_code == 200 and "Import rejected" in r.text
    r = client.get(f"/apps/{app_id}")
    assert "No captures imported" in r.text


def test_crawl_pages_render_and_start_a_separate_process(client, monkeypatch):
    import subprocess

    app_id = _register(client)
    assert client.get(f"/apps/{app_id}").status_code == 200       # crawl options render
    assert "No crawl has run" in client.get(f"/apps/{app_id}/crawl").text

    started = []
    monkeypatch.setattr(subprocess, "Popen", lambda cmd, **kw: started.append(cmd))
    r = client.post(f"/apps/{app_id}/crawl",
                    data={"submit_forms": "1", "confirm_production": "1"}, follow_redirects=False)
    assert r.status_code == 303
    cmd = started[0]
    assert cmd[1:3] == ["-m", "vaptscoper"] and "crawl" in cmd and "--submit-forms" in cmd
    assert "Working" in client.get(f"/apps/{app_id}/crawl").text      # just started
    import json
    path = Path("data/jobs") / f"crawl-{app_id}.json"
    job = json.loads(path.read_text())
    path.write_text(json.dumps(dict(job, pid=0, updated=1.0)))        # started long ago, no owner
    assert "stopped" in client.get(f"/apps/{app_id}/crawl").text


def test_submit_forms_blocked_on_production_without_confirmation(db):
    import pytest as _pytest
    from vaptscoper import crawler
    from vaptscoper.db import register_app

    prod = register_app(db, name="live", canonical_url="https://live.example", environment="production")
    with _pytest.raises(crawler.CrawlError, match="production"):
        crawler.crawl(db, prod, submit_forms=True, use_browser=False)


def test_session_path_is_keyed_by_role_and_slugified():
    from vaptscoper import cli
    assert cli._session_path("app1") == cli._session_path("app1", "")
    assert cli._session_path("app1", "Admin User") != cli._session_path("app1")
    assert cli._session_path("app1", "Admin User").endswith("app1--admin-user.json")
