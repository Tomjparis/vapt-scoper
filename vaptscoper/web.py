"""Browser UI. Server-rendered Jinja2 templates (autoescaping on), a small
amount of vanilla JS, and the same import/report logic as the CLI."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from urllib.parse import quote

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from . import ai, importers, jobs, reports
from .config import DEFAULT_HOST, DEFAULT_PORT
from .db import Database, delete_app, register_app, row_to_dict

UPLOAD_DIR = "data/uploads"


def create_app(db_path: str) -> FastAPI:
    db = Database(db_path)
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    app = FastAPI(title="vapt-scoper")
    tpl = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))
    tpl.env.trim_blocks = True
    tpl.env.lstrip_blocks = True

    def render(request, name, **ctx):
        return tpl.TemplateResponse(request, name, ctx)

    # ---------------------------------------------------------- portfolio
    @app.get("/", response_class=HTMLResponse)
    def portfolio(request: Request, owner: str = "", env: str = "", baseline: str = ""):
        apps = [row_to_dict(r) for r in db.query("SELECT * FROM apps ORDER BY name, environment")]
        rows = []
        for a in apps:
            if owner and owner.lower() not in a["owner_team"].lower():
                continue
            if env and a["environment"] != env.lower():
                continue
            latest = db.one("SELECT version FROM report_versions WHERE app_id=?"
                            " ORDER BY version DESC LIMIT 1", (a["id"],))
            if baseline == "yes" and not latest:
                continue
            if baseline == "no" and latest:
                continue
            cov = ""
            if latest:
                snap = json.loads(db.one("SELECT snapshot FROM report_versions"
                                         " WHERE app_id=? AND version=?",
                                         (a["id"], latest["version"]))["snapshot"])
                c = snap["coverage"]
                cov = (f"{c['endpoints_observed']} ep observed / "
                       f"{c['endpoints_matched']} matched, {c['screens']} screens, "
                       f"{c['workflow_steps_observed']}/{c['workflow_steps_total']} steps")
            rows.append({"app": a, "version": latest["version"] if latest else None,
                         "coverage": cov})
        owners = sorted({r["owner_team"] for r in db.query(
            "SELECT DISTINCT owner_team FROM apps") if r["owner_team"]})
        return render(request, "portfolio.html", rows=rows, owners=owners,
                      owner=owner, env=env, baseline=baseline)

    # ---------------------------------------------------------- register
    @app.get("/apps/new", response_class=HTMLResponse)
    def app_new(request: Request):
        return render(request, "app_new.html")

    @app.post("/apps/new")
    def app_create(request: Request, name: str = Form(...), canonical_url: str = Form(...),
                   environment: str = Form(...), owner_team: str = Form(""),
                   description: str = Form(""), roles: str = Form(""),
                   scope_note: str = Form(""), crawl_now: str = Form("")):
        try:
            app_id = register_app(
                db, name=name, canonical_url=canonical_url, environment=environment,
                owner_team=owner_team, description=description,
                expected_roles=[r.strip() for r in roles.split(",") if r.strip()],
                scope_note=scope_note)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        except sqlite3.IntegrityError:
            raise HTTPException(400, "this URL is already registered for that"
                                     " environment; open it from the portfolio page")
        if crawl_now:
            return start_crawl(app_id)
        return RedirectResponse(f"/apps/{app_id}", status_code=303)

    # ---------------------------------------------------------- crawl
    session_file = os.path.join("data", "sessions", "{}.json")
    db_file = os.path.abspath(db_path)

    def spawn(args: list[str], log_name: str) -> None:
        """Run `python -m vaptscoper ...` as its own process so it outlives a
        server restart."""
        os.makedirs("data/jobs", exist_ok=True)
        with open(os.path.join("data", "jobs", log_name), "ab") as log:
            subprocess.Popen([sys.executable, "-m", "vaptscoper", "--db", db_file, *args],
                             stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             start_new_session=True)

    def start_crawl(app_id: str, logged_in: bool = False, submit_forms: bool = False,
                    confirm_production: bool = False):
        row = db.one("SELECT environment FROM apps WHERE id=?", (app_id,))
        if not row:
            raise HTTPException(404, "app not found")
        job = jobs.read("crawl", app_id)
        if not job or job.get("state") != "running":
            args = ["crawl", "--app", app_id]
            if logged_in and os.path.isfile(session_file.format(app_id)):
                args.append("--logged-in")
            if submit_forms:
                args.append("--submit-forms")
                if confirm_production:
                    args.append("--confirm-production")
            jobs.write("crawl", app_id, state="running", progress={}, error="", version=0,
                       options=[], started=time.time(), pid=0)
            spawn(args, f"crawl-{app_id}.log")
        return RedirectResponse(f"/apps/{app_id}/crawl", status_code=303)

    @app.post("/apps/{app_id}/crawl")
    def crawl_start(app_id: str, logged_in: str = Form(""), submit_forms: str = Form(""),
                    confirm_production: str = Form("")):
        return start_crawl(app_id, bool(logged_in), bool(submit_forms),
                           bool(confirm_production))

    @app.get("/apps/{app_id}/crawl", response_class=HTMLResponse)
    def crawl_status(request: Request, app_id: str):
        row = db.one("SELECT name FROM apps WHERE id=?", (app_id,))
        if not row:
            raise HTTPException(404, "app not found")
        job = jobs.read("crawl", app_id) or {"state": "idle", "progress": {}, "error": "",
                                             "version": 0, "options": []}
        return render(request, "crawl_status.html", app_id=app_id, app_name=row["name"], job=job)

    # ---------------------------------------------------------- app detail
    @app.get("/apps/{app_id}", response_class=HTMLResponse)
    def app_detail(request: Request, app_id: str, msg: str = ""):
        row = db.one("SELECT * FROM apps WHERE id=?", (app_id,))
        if not row:
            raise HTTPException(404, "app not found")
        app = row_to_dict(row)
        captures = [row_to_dict(r) for r in db.query(
            "SELECT * FROM captures WHERE app_id=? ORDER BY created_at DESC", (app_id,))]
        versions = [r["version"] for r in db.query(
            "SELECT version FROM report_versions WHERE app_id=? ORDER BY version DESC",
            (app_id,))]
        snap = None
        if versions:
            snap = json.loads(db.one(
                "SELECT snapshot FROM report_versions WHERE app_id=? AND version=?",
                (app_id, max(versions)))["snapshot"])
        else:
            from .analysis import build_snapshot
            snap = build_snapshot(db, app_id)  # live view before first report
        return render(request, "app_detail.html", app=app, captures=captures,
                      versions=versions, snap=snap, msg=msg,
                      has_login=os.path.isfile(session_file.format(app_id)))

    @app.post("/apps/{app_id}/delete")
    def app_delete(app_id: str):
        delete_app(db, app_id)
        shutil.rmtree(os.path.join("data/reports", app_id), ignore_errors=True)
        return RedirectResponse("/", status_code=303)

    # ---------------------------------------------------------- import flow
    @app.post("/apps/{app_id}/import/preview", response_class=HTMLResponse)
    def import_preview(request: Request, app_id: str, file: UploadFile = File(...),
                       kind: str = Form("auto"), journey: str = Form(""),
                       role: str = Form(""), captured_at: str = Form(""),
                       source_label: str = Form(""), screen_url: str = Form("")):
        content = file.file.read()
        meta = {"kind": None if kind == "auto" else kind, "journey": journey,
                "role": role, "captured_at": captured_at,
                "source_label": source_label or (file.filename or "upload"),
                "screen_url": screen_url}
        try:
            prev = importers.preview(db, app_id, file.filename or "upload", content, meta)
        except importers.ImporterError as exc:
            return render(request, "import_error.html", app_id=app_id, error=str(exc))
        token = prev["sha256"][:16]
        with open(os.path.join(UPLOAD_DIR, token + ".bin"), "wb") as fh:
            fh.write(content)
        with open(os.path.join(UPLOAD_DIR, token + ".json"), "w") as fh:
            json.dump({"filename": file.filename or "upload", "meta": prev["meta"]}, fh)
        return render(request, "import_preview.html", app_id=app_id, preview=prev,
                      token=token)

    @app.post("/apps/{app_id}/import/confirm")
    def import_confirm(request: Request, app_id: str, token: str = Form(...),
                       first_party_hosts: list[str] = Form([])):
        try:
            with open(os.path.join(UPLOAD_DIR, token + ".bin"), "rb") as fh:
                content = fh.read()
            with open(os.path.join(UPLOAD_DIR, token + ".json")) as fh:
                staged = json.load(fh)
        except FileNotFoundError:
            raise HTTPException(400, "staged upload expired; re-run preview")
        result = importers.confirm(db, app_id, staged["filename"], content,
                                   staged["meta"], first_party_hosts)
        for suffix in (".bin", ".json"):
            try:
                os.remove(os.path.join(UPLOAD_DIR, token + suffix))
            except OSError:
                pass
        msg = result.get("message") or result["status"]
        return RedirectResponse(f"/apps/{app_id}?msg={msg}", status_code=303)

    # ---------------------------------------------------------- reports
    @app.post("/apps/{app_id}/reports/generate")
    def report_generate(app_id: str):
        result = reports.generate_bundle(db, app_id)
        return RedirectResponse(f"/apps/{app_id}/reports/{result['version']}",
                                status_code=303)

    @app.get("/apps/{app_id}/reports/{version}", response_class=HTMLResponse)
    def report_view(request: Request, app_id: str, version: int):
        row = db.one("SELECT snapshot FROM report_versions WHERE app_id=? AND version=?",
                     (app_id, version))
        if not row:
            raise HTTPException(404, "report version not found")
        snap = json.loads(row["snapshot"])
        vdir = os.path.join("data/reports", app_id, f"v{version}")
        artifact_names = sorted(n for n in os.listdir(vdir) if n != "ai.json") \
            if os.path.isdir(vdir) else []
        return render(request, "report_view.html", app=snap["app"], version=version,
                      snapshot=snap, artifacts=[a for a in artifact_names
                                                if a != "bundle.zip"])

    # ---------------------------------------------------------- AI analysis
    @app.post("/apps/{app_id}/reports/{version}/ai")
    def ai_start(app_id: str, version: int):
        try:
            ai.load_snapshot(db, app_id, version)
        except ai.AIError as exc:
            raise HTTPException(404, str(exc))
        job = jobs.read("ai", f"{app_id}-{version}")
        if not job or job.get("state") != "running":
            jobs.write("ai", f"{app_id}-{version}", state="running", error="", pid=0)
            spawn(["ai", "--app", app_id, "--version", str(version)],
                  f"ai-{app_id}-{version}.log")
        return RedirectResponse(f"/apps/{app_id}/reports/{version}/ai", status_code=303)

    @app.get("/apps/{app_id}/reports/{version}/ai", response_class=HTMLResponse)
    def ai_view(request: Request, app_id: str, version: int):
        try:
            snapshot = ai.load_snapshot(db, app_id, version)
        except ai.AIError as exc:
            raise HTTPException(404, str(exc))
        job = jobs.read("ai", f"{app_id}-{version}") or {}
        running = job.get("state") == "running"
        result = None
        path = os.path.join("data/reports", app_id, f"v{version}", "ai.json")
        if not running and os.path.isfile(path):
            with open(path) as fh:
                result = json.load(fh)
        return render(request, "ai_report.html", app=snapshot["app"], version=version,
                      running=running, error=job.get("error", "") if job.get("state") == "error" else "",
                      result=result)

    @app.get("/apps/{app_id}/reports/{version}/artifact/{name}")
    def report_artifact(app_id: str, version: int, name: str):
        if name not in reports.ARTIFACTS and name != "ai-report.md":
            raise HTTPException(404, "unknown artifact")
        path = os.path.join("data/reports", app_id, f"v{version}", name)
        if not os.path.isfile(path):
            raise HTTPException(404, "artifact not found")
        if name == "report.html":
            # self-contained page: no network, nothing external may load
            return FileResponse(path, media_type="text/html", headers={
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline';"
                                           " script-src 'unsafe-inline'; img-src data:"})
        return FileResponse(path, media_type="text/plain")

    @app.get("/apps/{app_id}/reports/{version}/download")
    def report_download(app_id: str, version: int):
        path = os.path.join("data/reports", app_id, f"v{version}", "bundle.zip")
        if not os.path.isfile(path):
            raise HTTPException(404, "bundle not found")
        return FileResponse(path, media_type="application/zip",
                            filename=f"vapt-{app_id}-v{version}.zip")

    @app.get("/apps/{app_id}/compare", response_class=HTMLResponse)
    def compare(request: Request, app_id: str, base: int = 0, head: int = 0):
        versions = [r["version"] for r in db.query(
            "SELECT version FROM report_versions WHERE app_id=? ORDER BY version DESC",
            (app_id,))]
        if not versions:
            return render(request, "compare.html", diff=None, versions=versions,
                          app_id=app_id, base=base, head=head)
        head = head or max(versions)
        base = base or max(v for v in versions if v < head) if any(v < head for v in versions) else head
        diff = reports.compare_versions(db, app_id, base, head) if base != head else \
            "_Select two different versions to compare._"
        return render(request, "compare.html", diff=diff, versions=versions,
                      app_id=app_id, base=base, head=head)

    return app


def serve(db_path: str, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT):
    import uvicorn
    uvicorn.run(create_app(db_path), host=host, port=port)
