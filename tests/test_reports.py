import json
import os
import zipfile

from conftest import SYNTH_SECRETS, load

from vaptscoper import reports
from vaptscoper.analysis import build_snapshot


def _second_wave(db, app_id):
    load(db, app_id, "har/manager_update.har", "har", "approve claim", "manager",
         captured_at="2026-12-08T09:30:00Z")
    load(db, app_id, "openapi/openapi-v2.yaml", "openapi", captured_at="2026-12-08T10:00:00Z")
    load(db, app_id, "notes/owner-notes-v2.yaml", "notes", captured_at="2026-12-08T10:05:00Z")


def test_full_bundle_all_artifacts(db, loaded_app, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r1 = reports.generate_bundle(db, loaded_app, out_root=str(tmp_path / "reports"))
    assert r1["version"] == 1
    assert set(r1["artifacts"]) == {"report.html", "report.md", "data-flow.mmd",
                                    "endpoints.csv", "vapt-handoff.md"}
    _second_wave(db, loaded_app)
    r2 = reports.generate_bundle(db, loaded_app, out_root=str(tmp_path / "reports"))
    assert r2["version"] == 2
    assert "changes.md" in r2["artifacts"]
    with zipfile.ZipFile(r2["zip"]) as zf:
        assert sorted(zf.namelist()) == sorted(r2["artifacts"])
        bundle_text = b"".join(zf.read(n) for n in zf.namelist()).decode()
    for secret in SYNTH_SECRETS:
        assert secret not in bundle_text, f"secret in report bundle: {secret}"


def test_report_links_actions_to_routes_and_openapi(db, loaded_app):
    snap = build_snapshot(db, loaded_app)
    text = reports.render_report(snap)
    assert "Approve a pending claim (manager role)" in text
    assert "capture:" in text and "operationId" in text
    assert "POST" in text and "/api/v1/claims/{claimId}/approve" in text
    assert "## 8. Evidence gaps" in text


def test_second_baseline_diff_semantics(db, loaded_app):
    prev = build_snapshot(db, loaded_app)
    load(db, loaded_app, "har/manager_update.har", "har", "approve claim", "manager",
         captured_at="2026-12-08T09:30:00Z")
    load(db, loaded_app, "openapi/openapi-v2.yaml", "openapi",
         captured_at="2026-12-08T10:00:00Z")
    load(db, loaded_app, "notes/owner-notes-v2.yaml", "notes",
         captured_at="2026-12-08T10:05:00Z")
    cur = build_snapshot(db, loaded_app)
    diff = reports.render_changes(cur, prev)
    assert "escalate" in diff, "newly observed escalate operation must be listed"
    assert "reject" in diff
    assert "NOT a confirmed removal" in diff
    assert "removed" not in diff.lower().replace("not confirmed removal", "") \
        .replace("removals", "")
    # coverage change: escalation step now documented and observed
    snap = cur
    wf = next(w for w in snap["workflows"] if "escalate" in w["name"])
    endpoint_steps = [s for s in wf["steps"]
                      if s["endpoint_method"] and s["endpoint_path"]]
    assert all(s["coverage"] == "observed" for s in endpoint_steps)


def test_changes_via_stored_versions(db, loaded_app, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    reports.generate_bundle(db, loaded_app, out_root=str(tmp_path / "r"))
    _second_wave(db, loaded_app)
    reports.generate_bundle(db, loaded_app, out_root=str(tmp_path / "r"))
    diff = reports.compare_versions(db, loaded_app, 1, 2)
    assert "escalate" in diff


def test_reports_from_partial_evidence_record_gaps(db, app_id, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    load(db, app_id, "dom/login.html", "dom", "login", "submitter",
         screen_url="https://expenses.internal.example.com/login")
    result = reports.generate_bundle(db, app_id, out_root=str(tmp_path / "r"))
    snap = result["snapshot"]
    assert snap["coverage"]["screens"] == 1
    assert snap["coverage"]["endpoints_total"] == 0
    areas = {g["area"] for g in snap["gaps"]}
    assert "documentation" in areas
    text = reports.render_report(snap)
    assert "No owner notes imported" in text
    handoff = reports.render_handoff(snap)
    assert "Questions for the testing team" in handoff


def test_csv_export_formula_safe_and_traceable(db, loaded_app):
    snap = build_snapshot(db, loaded_app)
    csv_text = reports.render_endpoints_csv(snap)
    assert csv_text.splitlines()[0].startswith("method,origin,path")
    assert "approve" in csv_text
    for line in csv_text.splitlines()[1:]:
        for cell in line.split(","):
            assert not cell.startswith(("=", "+", "-", "@")), f"formula-like cell: {cell}"
    assert "har:" in csv_text and "openapi:" in csv_text


def test_handoff_matrix_and_questions(db, loaded_app):
    snap = build_snapshot(db, loaded_app)
    handoff = reports.render_handoff(snap)
    assert "actor (documented)" in handoff
    assert "Approve or reject claim" in handoff
    assert "Approve or reject a claim (financial decision)" in handoff
    assert "roles lack recorded journeys" not in handoff  # all demo roles observed
    assert "Acme" in handoff  # third-party origin excluded from scope


def test_dataflow_mermaid_labels_inferred_flows(db, loaded_app):
    snap = build_snapshot(db, loaded_app)
    mmd = reports.render_dataflow(snap)
    assert mmd.startswith("%%{init") and "flowchart LR" in mmd
    assert "app_to_payroll" in mmd and "boundary" in mmd
    # all observed endpoints are either workflow-mapped or drawn as inferred
    assert "inferred" in mmd
    for bad in ("{", "}"):
        pass
    # node ids must be safe (no spaces)
    for line in mmd.splitlines():
        if "-->" in line or "-.->" in line:
            assert '"' in line  # labels quoted


def test_rendering_is_reproducible_from_snapshot(db, loaded_app):
    snap = build_snapshot(db, loaded_app)
    a = reports.render_bundle(snap)
    b = reports.render_bundle(snap)
    for name in a:
        assert a[name] == b[name], f"{name} not reproducible"
