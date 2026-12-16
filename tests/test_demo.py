import json
import os
import sys
from pathlib import Path

import pytest

from conftest import SYNTH_SECRETS

from vaptscoper import cli
from vaptscoper.db import Database

ROOT = Path(__file__).resolve().parent.parent


def test_demo_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(ROOT)
    db_path = str(tmp_path / "demo.db")
    fixtures = str(ROOT / "fixtures" / "expenseflow")
    assert cli.run_demo(db_path, fixtures) == 0
    out = capsys.readouterr().out
    assert "baseline report: v1" in out and "updated report:  v2" in out

    db = Database(db_path)
    app = db.one("SELECT * FROM apps")
    assert app and app["environment"] == "staging"
    v1 = db.one("SELECT snapshot FROM report_versions WHERE version=1")
    v2 = db.one("SELECT snapshot FROM report_versions WHERE version=2")
    assert v1 and v2
    snap2 = json.loads(v2["snapshot"])
    # second baseline: escalate observed, coverage grew
    paths = [e["path"] for e in snap2["endpoints"]]
    assert any(p.endswith("/escalate") for p in paths)
    wf = next(w for w in snap2["workflows"] if "escalate" in w["name"])
    endpoint_steps = [s for s in wf["steps"]
                      if s["endpoint_method"] and s["endpoint_path"]]
    assert wf["coverage"]["observed_steps"] == len(endpoint_steps)
    # but unobserved reject is not claimed removed in changes.md
    changes = Path(f"data/reports/{app['id']}/v2/changes.md").read_text()
    assert "escalate" in changes and "NOT a confirmed removal" in changes
    assert "reject" in changes
    # every artifact present and secret-free
    for name in ("report.md", "data-flow.mmd", "endpoints.csv",
                 "vapt-handoff.md", "changes.md"):
        text = Path(f"data/reports/{app['id']}/v2/{name}").read_text()
        for secret in SYNTH_SECRETS:
            assert secret not in text, f"{secret} leaked into {name}"
    db.close()
    # CLI entry points
    assert cli.main(["--db", db_path, "list"]) == 0
    assert "ExpenseFlow" in capsys.readouterr().out


def test_cli_import_preview_then_confirm(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    db_path = str(tmp_path / "cli.db")
    assert cli.main(["--db", db_path, "register", "--name", "ExpenseFlow",
                     "--url", "https://expenses.internal.example.com",
                     "--env", "staging"]) == 0
    app_id = Database(db_path).one("SELECT id FROM apps")["id"]
    har = str(ROOT / "fixtures/expenseflow/har/submitter.har")
    assert cli.main(["--db", db_path, "import", "--app", app_id,
                     "--file", har, "--journey", "submit claim",
                     "--role", "submitter"]) == 0  # preview mode
    assert "re-run with --yes" in capsys.readouterr().out
    assert cli.main(["--db", db_path, "import", "--app", app_id,
                     "--file", har, "--journey", "submit claim",
                     "--role", "submitter", "--yes"]) == 0
    assert '"status": "imported"' in capsys.readouterr().out
    # duplicate
    assert cli.main(["--db", db_path, "import", "--app", app_id,
                     "--file", har, "--yes"]) == 0
    assert '"status": "duplicate"' in capsys.readouterr().out
    # report + compare need a second version; just generate one here
    assert cli.main(["--db", db_path, "report", "--app", app_id,
                     "--out", str(tmp_path / "reports")]) == 0
    assert "changes.md was not generated" in capsys.readouterr().out
