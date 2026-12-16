"""CLI sharing the same import/report logic as the web UI."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time

from . import ai, crawler, importers, jobs, reports, vulnscan
from .config import DEFAULT_DB_PATH, DEFAULT_HOST, DEFAULT_PORT
from .db import Database, delete_app, register_app, row_to_dict


def _db(path: str) -> Database:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    return Database(path)


def cmd_register(args) -> int:
    db = _db(args.db)
    try:
        app_id = register_app(
            db, name=args.name, canonical_url=args.url, environment=args.env,
            owner_team=args.owner or "", description=args.description or "",
            expected_roles=[r.strip() for r in (args.roles or "").split(",") if r.strip()],
            scope_note=args.scope_note or "")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"registered app {app_id} ({args.name}, {args.env})")
    return 0


def cmd_list(args) -> int:
    db = _db(args.db)
    apps = [row_to_dict(r) for r in db.query("SELECT * FROM apps ORDER BY name, environment")]
    for a in apps:
        latest = db.one("SELECT version FROM report_versions WHERE app_id=?"
                        " ORDER BY version DESC LIMIT 1", (a["id"],))
        print(f"{a['id']}  {a['name']} [{a['environment']}] {a['canonical_url']}"
              f"  owner={a['owner_team'] or '-'} baseline={'v' + str(latest['version']) if latest else 'none'}")
    if not apps:
        print("no apps registered")
    return 0


def cmd_import(args) -> int:
    db = _db(args.db)
    with open(args.file, "rb") as fh:
        content = fh.read()
    meta = {"kind": args.kind, "journey": args.journey or "", "role": args.role or "",
            "captured_at": args.captured_at or "",
            "source_label": args.source or os.path.basename(args.file),
            "screen_url": args.screen_url or ""}
    if not args.yes:
        prev = importers.preview(db, args.app, os.path.basename(args.file), content, meta)
        print(f"preview of {prev['filename']} (kind={prev['kind']}, sha256={prev['sha256'][:16]}…)")
        print(f"  evidence items to store: {prev['evidence_items']}")
        for k, v in prev["counts"].items():
            print(f"  {k}: {v}")
        for w in prev["warnings"]:
            print(f"  warning: {w}")
        print(f"  first-party hosts (default): {', '.join(prev['suggested_first_party']) or '-'}")
        print(f"  third-party hosts: {', '.join(prev['third_party_hosts']) or '-'}")
        print("re-run with --yes to confirm, plus --first-party-host for extra in-scope hosts")
        return 0
    result = importers.confirm(db, args.app, os.path.basename(args.file), content,
                               meta, args.first_party_host or [])
    print(json.dumps(result, indent=2))
    return 0 if result["status"] in ("imported", "duplicate") else 1


def cmd_report(args) -> int:
    db = _db(args.db)
    result = reports.generate_bundle(db, args.app, out_root=args.out)
    print(f"generated report version v{result['version']} for app {args.app}")
    for name in result["artifacts"]:
        print(f"  {os.path.join(result['dir'], name)}")
    print(f"  bundle: {result['zip']}")
    if not result["has_changes"]:
        print("note: no prior baseline, so changes.md was not generated")
    return 0


def _crawl_options(sp) -> None:
    sp.add_argument("--app", required=True)
    sp.add_argument("--max-pages", type=int, default=crawler.DEFAULT_MAX_PAGES,
                    help="page limit (default 1000)")
    sp.add_argument("--no-browser", action="store_true",
                    help="plain GETs only; do not run JavaScript")
    sp.add_argument("--respect-robots", action="store_true",
                    help="obey robots.txt (ignored by default)")
    sp.add_argument("--no-interact", action="store_true",
                    help="do not click through pages (load and scroll only)")
    sp.add_argument("--submit-forms", action="store_true",
                    help="also submit forms with dummy data (can create real records)")
    sp.add_argument("--confirm-production", action="store_true",
                    help="allow --submit-forms against a production environment")
    sp.add_argument("--logged-in", action="store_true",
                    help="crawl as the user saved by `record`")
    sp.add_argument("--role", default="", help="which saved login to use (see `vaptscoper"
                    " sessions`); default: the unnamed one")
    sp.add_argument("--gateway", action="store_true",
                    help="send every request through the scoping gateway (scope, rate limit, audit log)")
    sp.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                    help="extra host (and its subdomains) in scope; repeatable")
    sp.add_argument("--out-of-scope", choices=("passive", "block", "allow"), default="passive",
                    help="passive (default): out-of-scope hosts get GET/HEAD only; block: nothing; allow: all")
    sp.add_argument("--rate", type=float, default=5.0, help="max requests per second per host (default 5)")
    sp.add_argument("--max-requests", type=int, default=50000, help="request budget for the run")
    sp.add_argument("--out", default="data/reports")


def cmd_watch(args) -> int:
    """Crawl, report, sleep, repeat. Run it in a terminal, tmux or launchd."""
    match = re.fullmatch(r"(\d+)([mhd])", args.every.strip().lower())
    if not match:
        print("error: --every must look like 30m, 12h or 7d", file=sys.stderr)
        return 2
    seconds = int(match[1]) * {"m": 60, "h": 3600, "d": 86400}[match[2]]
    while True:
        print(f"[{time.strftime('%Y-%m-%d %H:%M')}] crawling {args.app}")
        cmd_crawl(args)             # a failed run is reported and the loop carries on
        print(f"next run in {args.every}")
        time.sleep(seconds)


def cmd_crawl(args) -> int:
    db = _db(args.db)
    session = _session_path(args.app, args.role)
    if args.logged_in and not os.path.isfile(session):
        hint = f" --role {args.role}" if args.role else ""
        print(f"error: no saved login; run: vaptscoper record --app {args.app}{hint}", file=sys.stderr)
        return 1

    last = [0.0]
    jobs.write("crawl", args.app, state="running", progress={}, error="", version=0,
               options=(["logged in"] if args.logged_in else [])
               + (["forms submitted with dummy data"] if args.submit_forms else []),
               started=time.time())

    def show(p):
        print(f"\r  page {p['visits']}/{p['max_pages']} · {p['queued']} queued · {p['url'][:70]:<70}",
              end="", flush=True)
        if time.time() - last[0] > 2:
            last[0] = time.time()
            jobs.write("crawl", args.app, progress=p)

    gate = None
    try:
        if args.gateway:
            from .gateway import Gateway
            app = importers.get_app(db, args.app)
            gate = Gateway(args.app, app["host"], _data_dir(args.db), allow_hosts=args.allow_host,
                           out_of_scope=args.out_of_scope, rate=args.rate,
                           max_requests=args.max_requests).__enter__()
            print(f"gateway on {gate.proxy_url} · in scope: {', '.join(gate.allow)} ·"
                  f" out of scope: {gate.policy} · {gate.rate:g} req/s per host")
            print(f"  audit log: {gate.audit_path}\n  emergency stop: touch {gate.stop_file}")
        found = crawler.crawl(db, args.app, max_pages=args.max_pages,
                              use_browser=not args.no_browser,
                              respect_robots=args.respect_robots,
                              interact=not args.no_interact,
                              submit_forms=args.submit_forms,
                              confirm_production=args.confirm_production,
                              session_file=session if args.logged_in else None,
                              progress=show, gateway=gate)
    except Exception as exc:
        print(f"\nerror: {exc}", file=sys.stderr)
        jobs.write("crawl", args.app, state="error", error=str(exc) or type(exc).__name__)
        return 1
    finally:
        if gate:
            gate.__exit__()
    print(f"\ncrawled ({found['mode']}) {found['pages']} page(s),"
          f" recorded {found['requests']} request(s)")
    if gate:
        _print_audit(gate.summary())
    for err in found["errors"]:
        print(f"  warning: {err}")
    code = cmd_report(args)
    version = db.one("SELECT MAX(version) AS v FROM report_versions WHERE app_id=?",
                     (args.app,))["v"]
    jobs.write("crawl", args.app, state="done", version=version or 0,
               warnings=found["errors"][:20])
    return code


def _data_dir(db_path) -> str:
    return os.path.dirname(os.path.abspath(db_path or DEFAULT_DB_PATH))


def _print_audit(s: dict) -> None:
    print(f"gateway: {s['allowed']} request(s) allowed, {s['blocked']} blocked;"
          f" audit log {'intact' if s['chain_intact'] else 'TAMPERED: ' + s['chain_problem']}")
    for host, n in list(s["blocked_hosts"].items())[:8]:
        print(f"  blocked {n:>5} x {host}   (to allow: --allow-host {host})")
    print(f"  log: {s['log']}")


def cmd_scan(args) -> int:
    """Active, non-destructive vulnerability checks. Needs written authorisation;
    always runs through a gateway, scoped and rate-limited."""
    import glob
    from .gateway import Gateway, GatewayError

    db = _db(args.db)
    app = importers.get_app(db, args.app)
    session = _session_path(args.app, args.role)
    if args.logged_in and not os.path.isfile(session):
        hint = f" --role {args.role}" if args.role else ""
        print(f"error: no saved login; run: vaptscoper record --app {args.app}{hint}", file=sys.stderr)
        return 1
    compare_session = None
    if args.compare_role:
        compare_session = _session_path(args.app, args.compare_role)
        if not os.path.isfile(compare_session):
            print(f"error: no saved login for --compare-role {args.compare_role}; run:"
                 f" vaptscoper record --app {args.app} --role {args.compare_role}", file=sys.stderr)
            return 1
    if not args.confirm_authorized:
        print("error: pass --confirm-authorized — only when you have written authorisation"
              " to actively test this target", file=sys.stderr)
        return 1
    if app["environment"] == "production" and not args.confirm_production:
        print("error: this app is registered as production; active checks also need"
              " --confirm-production, because they send real requests to it", file=sys.stderr)
        return 1

    try:
        with Gateway(args.app, app["host"], _data_dir(args.db), allow_hosts=args.allow_host,
                     out_of_scope=args.out_of_scope, rate=args.rate,
                     max_requests=args.max_requests * 8) as gate:
            audit_line = "  audit log: " + gate.audit_path
            stop_line = "  emergency stop: touch " + gate.stop_file
            print(f"gateway on {gate.proxy_url} · in scope: {', '.join(gate.allow)} ·"
                  f" out of scope: {gate.policy} · {gate.rate:g} req/s per host")
            print(audit_line + "\n" + stop_line)

            def show(p):
                line = f"  endpoint {p['target']}/{p['total']} · {p['url'][:80]:<80}"
                print("\r" + line, end="", flush=True)

            result = vulnscan.run(db, args.app, gate.opener(),
                                  confirm_authorized=True, confirm_production=True,
                                  session_file=session if args.logged_in else None,
                                  role=args.role, compare_session_file=compare_session,
                                  compare_role=args.compare_role,
                                  max_targets=args.max_targets, progress=show)
    except (vulnscan.VulnScanError, GatewayError) as exc:
        print("\nerror: " + str(exc), file=sys.stderr)
        return 1
    print()
    _print_audit(gate.summary())
    by_sev = {}
    for f in result.findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    tail = ", ".join(f"{n} {s}" for s, n in by_sev.items()) if result.findings else "0 findings"
    print(f"scan: {result.targets_tested} endpoint(s) tested, {result.requests_sent} request(s)"
         f" sent, {len(result.findings)} finding(s) — {tail}")
    out_dir = os.path.join(args.out, args.app)
    version_dirs = sorted(glob.glob(os.path.join(out_dir, "v*")),
                          key=lambda p: int(os.path.basename(p)[1:]))
    out_dir = version_dirs[-1] if version_dirs else os.path.join("data", "scans")
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, "scan-findings.json")
    md_path = os.path.join(out_dir, "scan-findings.md")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(result.as_dict(), f, indent=2)
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(vulnscan.render_markdown(result, app["name"]))
    print("  " + md_path + "\n  " + json_path)
    return 0


def cmd_audit(args) -> int:
    """Summarise and verify a gateway audit log (default: the newest)."""
    import glob
    from . import gatepolicy
    path = args.file or max(glob.glob(os.path.join(_data_dir(args.db), "gateway", "audit-*.jsonl")),
                            default="", key=os.path.getmtime)
    if not path:
        print("no audit logs yet", file=sys.stderr)
        return 1
    s = gatepolicy.summarize(path)
    _print_audit(s)
    for host, h in sorted(s["hosts"].items(), key=lambda kv: -(kv[1]["allowed"] + kv[1]["blocked"]))[:25]:
        print(f"  {host:<48} allowed {h['allowed']:>6}  blocked {h['blocked']:>5}  [{h['scope']} scope]")
    return 0 if s["chain_intact"] else 2


def _role_slug(role: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", role.strip().lower()).strip("-")


def _session_path(app_id: str, role: str = "") -> str:
    """One saved login per (app, role); role "" keeps the original filename
    so sessions recorded before roles existed still work."""
    name = app_id if not role else f"{app_id}--{_role_slug(role)}"
    return os.path.join(os.path.dirname(os.path.abspath(DEFAULT_DB_PATH)), "sessions",
                        f"{name}.json")


def cmd_sessions(args) -> int:
    """List the saved logins (roles) recorded for an app."""
    import glob
    base = os.path.dirname(_session_path(args.app))
    paths = sorted(glob.glob(os.path.join(base, f"{args.app}*.json")))
    if not paths:
        print(f"no saved logins for {args.app}; run: vaptscoper record --app {args.app}")
        return 0
    for p in paths:
        name = os.path.basename(p)[:-5]
        role = name[len(args.app) + 2:] if name.startswith(args.app + "--") else "(unnamed)"
        print(f"  {role:<24} {p}")
    return 0


def cmd_record(args) -> int:
    """Open a browser, let the person log in and use the app, then import it."""
    import threading
    from . import browser
    db = _db(args.db)
    app = importers.get_app(db, args.app)
    role_label = " ".join(args.role) if isinstance(args.role, list) else (args.role or "")
    path = _session_path(args.app, role_label)
    if args.clear:
        if os.path.isfile(path):
            os.remove(path)
        print("saved login deleted")
        return 0
    done = threading.Event()
    threading.Thread(target=lambda: (input(), done.set()), daemon=True).start()
    print(f"A browser window opens at {app['canonical_url']}.\n"
          "Log in and use the app the way a real user would (including OTP or MFA).\n"
          "Press Enter here when you are finished.")
    try:
        sess, snapshots = browser.record(app["canonical_url"], app["host"], path, done)
    except browser.BrowserUnavailable as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    pages = [{"pageref": f"page_{i}", "title": ""} for i, _ in enumerate(snapshots)]
    label = " ".join(args.journey) if args.journey else "recorded session"
    crawler.import_results(db, app, sess, sess.har, pages, snapshots, mode="recorded",
                           journey=label, role=role_label)
    print(f"recorded {len(sess.calls)} distinct call(s) across {len(snapshots)} page(s).")
    role_flag = f" --role {role_label}" if role_label else ""
    print(f"login saved to {path} (owner-only file; delete with: vaptscoper record --app"
          f" {args.app}{role_flag} --clear)")
    return 0


def cmd_ai(args) -> int:
    db = _db(args.db)
    version = args.version or db.one(
        "SELECT MAX(version) AS v FROM report_versions WHERE app_id=?", (args.app,))["v"]
    key = f"{args.app}-{version}"
    jobs.write("ai", key, state="running", error="")
    try:
        snapshot = ai.load_snapshot(db, args.app, version)
        vdir = os.path.join(args.out, args.app, f"v{version}")
        try:
            prev = ai.load_snapshot(db, args.app, version - 1) if version > 1 else None
        except ai.AIError:
            prev = None
        ai.write_ai_report(snapshot, vdir, prev=prev)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        jobs.write("ai", key, state="error", error=str(exc) or type(exc).__name__)
        return 1
    jobs.write("ai", key, state="done")
    print(os.path.join(vdir, "ai-report.md"))
    return 0


def cmd_compare(args) -> int:
    db = _db(args.db)
    print(reports.compare_versions(db, args.app, args.base, args.head))
    return 0


def cmd_delete(args) -> int:
    db = _db(args.db)
    delete_app(db, args.app)
    import shutil
    shutil.rmtree(os.path.join(args.out or "data/reports", args.app), ignore_errors=True)
    print(f"deleted app {args.app} and its evidence/reports")
    return 0


def cmd_demo(args) -> int:
    return run_demo(args.db, args.fixtures)


def run_demo(db_path: str = "data/demo.db",
             fixtures: str = "fixtures/expenseflow") -> int:
    """Load synthetic fixtures into a fresh DB and generate the report bundle."""
    if os.path.exists(db_path):
        os.remove(db_path)
    db = _db(db_path)
    app_id = register_app(
        db, name="ExpenseFlow", canonical_url="https://expenses.internal.example.com",
        environment="staging", owner_team="Finance Engineering",
        description="Expense claim submission, approval and reimbursement export.",
        expected_roles=["submitter", "manager", "finance_admin"],
        scope_note=("In scope: expenses.internal.example.com and static assets CDN "
                    "assets.expenses.internal.example.com. Out of scope: Acme Payroll "
                    "SFTP endpoint (third party), denial-of-service testing."))
    print(f"registered demo app {app_id}")

    base_first_party = ["assets.expenses.internal.example.com"]

    def imp(path, kind, journey, role, **kw):
        with open(os.path.join(fixtures, path), "rb") as fh:
            content = fh.read()
        meta = {"kind": kind, "journey": journey, "role": role,
                "captured_at": kw.get("captured_at", "2026-12-01T10:00:00Z"),
                "source_label": os.path.basename(path),
                "screen_url": kw.get("screen_url", "")}
        result = importers.confirm(db, app_id, os.path.basename(path), content,
                                   meta, kw.get("first_party", base_first_party))
        print(f"  {path}: {result['status']}"
              + (f" ({result.get('message', '')})" if result["status"] != "imported" else ""))
        return result

    # --- baseline evidence ---
    for f, j, r, su in [
        ("dom/login.html", "login", "submitter", "https://expenses.internal.example.com/login"),
        ("dom/claim-form.html", "submit claim", "submitter",
         "https://expenses.internal.example.com/claims/new"),
        ("dom/manager-queue.html", "approve claim", "manager",
         "https://expenses.internal.example.com/manager/queue"),
        ("dom/finance-export.html", "reimbursement export", "finance_admin",
         "https://expenses.internal.example.com/finance/export"),
    ]:
        imp(f, "dom", j, r, screen_url=su)
    imp("openapi/openapi.yaml", "openapi", "", "")
    imp("notes/owner-notes.yaml", "notes", "", "")
    imp("har/submitter.har", "har", "submit claim", "submitter")
    imp("har/manager_baseline.har", "har", "approve claim", "manager")
    imp("har/finance.har", "har", "reimbursement export", "finance_admin")

    v1 = reports.generate_bundle(db, app_id)
    print(f"\nbaseline report: v{v1['version']} -> {v1['dir']}")

    # --- second wave: new evidence (new operation, changed coverage) ---
    imp("har/manager_update.har", "har", "approve claim", "manager",
        captured_at="2026-12-08T09:30:00Z")
    imp("openapi/openapi-v2.yaml", "openapi", "", "",
        captured_at="2026-12-08T10:00:00Z")
    imp("notes/owner-notes-v2.yaml", "notes", "", "",
        captured_at="2026-12-08T10:05:00Z")
    v2 = reports.generate_bundle(db, app_id)
    print(f"updated report:  v{v2['version']} -> {v2['dir']}")
    print("\nserve the UI with:")
    print(f"  {sys.executable} -m vaptscoper --db {db_path} serve")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="vaptscoper",
                                description="Local-first app inventory & VAPT scoping")
    p.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite database path")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("serve", help="run the web UI (localhost only)")
    sp.add_argument("--host", default=DEFAULT_HOST)
    sp.add_argument("--port", type=int, default=DEFAULT_PORT)
    sp.set_defaults(func=lambda a: _serve(a))

    sp = sub.add_parser("register")
    sp.add_argument("--name", required=True)
    sp.add_argument("--url", required=True)
    sp.add_argument("--env", required=True)
    sp.add_argument("--owner")
    sp.add_argument("--description")
    sp.add_argument("--roles")
    sp.add_argument("--scope-note")
    sp.set_defaults(func=cmd_register)

    sp = sub.add_parser("list")
    sp.set_defaults(func=cmd_list)

    sp = sub.add_parser("import", help="preview (default) or confirm (--yes) an import")
    sp.add_argument("--app", required=True)
    sp.add_argument("--file", required=True)
    sp.add_argument("--kind", default=None, choices=[None, "har", "dom", "openapi", "notes", "recon"])
    sp.add_argument("--journey")
    sp.add_argument("--role")
    sp.add_argument("--captured-at")
    sp.add_argument("--source")
    sp.add_argument("--screen-url")
    sp.add_argument("--first-party-host", action="append")
    sp.add_argument("--yes", action="store_true")
    sp.set_defaults(func=cmd_import)

    sp = sub.add_parser("report")
    sp.add_argument("--app", required=True)
    sp.add_argument("--out", default="data/reports")
    sp.set_defaults(func=cmd_report)

    sp = sub.add_parser("crawl", help="visit the app's URL, then generate a report")
    _crawl_options(sp)
    sp.set_defaults(func=cmd_crawl)

    sp = sub.add_parser("watch", help="re-crawl on a schedule; each run adds a report version")
    _crawl_options(sp)
    sp.add_argument("--every", default="7d", help="interval such as 12h, 7d (default 7d)")
    sp.set_defaults(func=cmd_watch)

    sp = sub.add_parser("record", help="log in by hand in a browser and record the session")
    sp.add_argument("--app", required=True)
    sp.add_argument("--journey", nargs="+", help="label for what you do, e.g. enrol in a batch")
    sp.add_argument("--role", nargs="+", help="role of the account you log in with, e.g. admin"
                    " (also how --compare-role in `scan` finds it; one saved login per role)")
    sp.add_argument("--clear", action="store_true", help="delete the saved login")
    sp.set_defaults(func=cmd_record)

    sp = sub.add_parser("scan", help="active, authorised vulnerability checks (needs"
                       " --confirm-authorized); always through the gateway")
    sp.add_argument("--app", required=True)
    sp.add_argument("--confirm-authorized", action="store_true",
                    help="you have written authorisation to actively test this target")
    sp.add_argument("--confirm-production", action="store_true",
                    help="allow checks against a production environment")
    sp.add_argument("--logged-in", action="store_true", help="send the saved login's cookies")
    sp.add_argument("--role", default="", help="which saved login to use as --logged-in (see"
                    " `vaptscoper sessions`); default: the unnamed one")
    sp.add_argument("--compare-role", default="", help="a second saved login (see `vaptscoper"
                    " sessions`): checks whether it can also reach endpoints seen only under"
                    " --role, a genuine cross-role access-control test")
    sp.add_argument("--allow-host", action="append", default=[], metavar="HOST")
    sp.add_argument("--out-of-scope", choices=("passive", "block", "allow"), default="block",
                    help="default block: active checks never touch a host you did not name")
    sp.add_argument("--rate", type=float, default=2.0, help="requests per second per host (default 2)")
    sp.add_argument("--max-requests", type=int, default=400, help="overall request budget")
    sp.add_argument("--max-targets", type=int, default=60, help="distinct endpoints to test")
    sp.add_argument("--out", default="data/reports")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("sessions", help="list saved logins (roles) recorded for an app")
    sp.add_argument("--app", required=True)
    sp.set_defaults(func=cmd_sessions)

    sp = sub.add_parser("audit", help="summarise and verify a gateway audit log")
    sp.add_argument("--file", help="log to read (default: the newest)")
    sp.set_defaults(func=cmd_audit)

    sp = sub.add_parser("ai", help="AI flow analysis and report (local Ollama)")
    sp.add_argument("--app", required=True)
    sp.add_argument("--version", type=int, help="report version (default: latest)")
    sp.add_argument("--out", default="data/reports")
    sp.set_defaults(func=cmd_ai)

    sp = sub.add_parser("compare")
    sp.add_argument("--app", required=True)
    sp.add_argument("--base", type=int, required=True)
    sp.add_argument("--head", type=int, required=True)
    sp.set_defaults(func=cmd_compare)

    sp = sub.add_parser("delete", help="delete an app and all its evidence/reports")
    sp.add_argument("--app", required=True)
    sp.add_argument("--out", default="data/reports")
    sp.set_defaults(func=cmd_delete)

    sp = sub.add_parser("demo", help="load synthetic fixtures and generate reports")
    sp.add_argument("--db", default="data/demo.db")
    sp.add_argument("--fixtures", default="fixtures/expenseflow")
    sp.set_defaults(func=cmd_demo)

    args = p.parse_args(argv)
    return args.func(args)


def _serve(args) -> int:
    from .web import serve
    serve(args.db, args.host, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
