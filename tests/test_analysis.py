import json

from conftest import load

from vaptscoper import importers
from vaptscoper.analysis import build_snapshot


def _ep(snapshot, method, suffix):
    for e in snapshot["endpoints"]:
        if e["method"] == method and e["path"].endswith(suffix):
            return e
    raise AssertionError(f"endpoint not found: {method} *{suffix}")


def test_endpoint_linked_to_openapi_operation_with_evidence(db, loaded_app):
    snap = build_snapshot(db, loaded_app)
    ep = _ep(snap, "POST", "/approve")
    assert ep["match"] == "matched"
    assert ep["template"] == "/api/v1/claims/{claimId}/approve"
    kinds = {e["type"] for e in ep["evidence"]}
    assert kinds == {"har", "openapi"}
    doc = [p for p in ep["purposes"] if p["status"] == "documented"]
    assert doc and "Approve a pending claim" in doc[0]["text"]
    assert "manager" in ep["roles"]
    assert 200 in ep["status_codes"]


def test_claim_routes_use_template_param_names(db, loaded_app):
    snap = build_snapshot(db, loaded_app)
    paths = {e["path"] for e in snap["endpoints"]}
    assert "/api/v1/claims/{claimId}/approve" in paths
    assert not any("0192d1b4" in p for p in paths)


def test_roles_observed_vs_documented(db, loaded_app):
    snap = build_snapshot(db, loaded_app)
    assert {"submitter", "manager", "finance_admin"} <= set(snap["roles"]["documented"])
    assert set(snap["roles"]["observed"]) == {"submitter", "manager", "finance_admin"}
    # observed journey roles must not be reported as authorization facts
    for e in snap["endpoints"]:
        assert all(not r.startswith("actor:") for r in e["roles"])


def test_workflow_steps_resolved_and_coverage_counted(db, loaded_app):
    snap = build_snapshot(db, loaded_app)
    wf = next(w for w in snap["workflows"] if w["name"] == "Approve or reject claim")
    resolved = {s["endpoint_ref"] for s in wf["steps"]}
    assert "POST /api/v1/claims/{claimId}/approve" in resolved
    assert "POST /api/v1/claims/{claimId}/reject" in resolved
    endpoint_steps = [s for s in wf["steps"]
                      if s["endpoint_method"] and s["endpoint_path"]]
    assert all(s["coverage"] == "observed" for s in endpoint_steps)


def test_documented_only_operations_listed(db, loaded_app):
    snap = build_snapshot(db, loaded_app)
    doc_only = [e for e in snap["endpoints"] if e["match"] == "documented_only"]
    assert any(e["template"] == "/api/v1/claims/{claimId}" for e in doc_only)


def test_ambiguous_openapi_match_flagged(db, app_id):
    doc = b"""
openapi: 3.0.3
info: {title: Ambig, version: '1'}
servers: [{url: 'https://expenses.internal.example.com'}]
paths:
  /api/v1/orders/{orderId}/items:
    get: {operationId: a, summary: A, responses: {'200': {description: ok}}}
  /api/v1/orders/{lineId}/items:
    get: {operationId: b, summary: B, responses: {'200': {description: ok}}}
"""
    importers.confirm(db, app_id, "ambig.yaml", doc, {"kind": "openapi"}, [])
    har = b"""{"log": {"entries": [
      {"request": {"method": "GET", "url": "https://expenses.internal.example.com/api/v1/orders/123456/items"},
       "response": {"status": 200, "content": {"mimeType": "application/json"}}}]}}"""
    importers.confirm(db, app_id, "ambig.har", har,
                      {"kind": "har", "journey": "j", "role": "r"}, [])
    snap = build_snapshot(db, app_id)
    ep = _ep(snap, "GET", "/items")
    assert ep["match"] == "ambiguous"
    assert len(ep["ambiguous_templates"]) == 2
    assert any(g["area"] == "endpoint" and "multiple OpenAPI" in g["description"]
               for g in snap["gaps"])


def test_rerecorded_journey_supersedes_old_capture(db, app_id):
    load(db, app_id, "har/manager_baseline.har", "har", "approve claim", "manager",
         captured_at="2026-12-01T10:00:00Z")
    snap1 = build_snapshot(db, app_id)
    assert any(e["path"].endswith("/reject") for e in snap1["endpoints"])
    load(db, app_id, "har/manager_update.har", "har", "approve claim", "manager",
         captured_at="2026-12-08T09:30:00Z")
    snap2 = build_snapshot(db, app_id)
    paths = {e["path"] for e in snap2["endpoints"]}
    assert any(p.endswith("/escalate") for p in paths)
    assert not any(p.endswith("/reject") for p in paths), \
        "superseded journey's reject observation must not survive"


def test_snapshot_stable_ordering(db, loaded_app):
    s1 = json.dumps(build_snapshot(db, loaded_app)["endpoints"], sort_keys=True)
    s2 = json.dumps(build_snapshot(db, loaded_app)["endpoints"], sort_keys=True)
    assert s1 == s2
