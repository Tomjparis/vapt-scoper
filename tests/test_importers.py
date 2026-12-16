import json

from conftest import SYNTH_SECRETS, load

from vaptscoper import importers
from vaptscoper.db import row_to_dict


def _db_bytes(db) -> bytes:
    db._conn.commit()
    with open(db.path, "rb") as fh:
        return fh.read()


def test_har_import_sanitizes_secrets(db, app_id, tmp_path):
    res = load(db, app_id, "har/submitter.har", "har", "submit claim", "submitter")
    assert res["status"] == "imported"
    blob = _db_bytes(db)
    for secret in SYNTH_SECRETS:
        assert secret.encode() not in blob, f"secret persisted: {secret}"


def test_har_normalizes_claim_ids_and_keeps_query_names(db, app_id):
    load(db, app_id, "har/submitter.har", "har", "submit claim", "submitter")
    rows = db.query("SELECT payload FROM evidence WHERE category='endpoint_obs'")
    paths = {json.loads(r["payload"])["path"] for r in rows}
    assert "/api/v1/claims/{id}/receipts" in paths
    assert "/api/v1/claims" in paths
    claims = [json.loads(r["payload"]) for r in rows
              if json.loads(r["payload"])["path"] == "/api/v1/claims"
              and json.loads(r["payload"])["method"] == "GET"]
    assert claims and claims[0]["query_names"] == ["scope", "token"]


def test_duplicate_import_is_idempotent(db, app_id):
    r1 = load(db, app_id, "har/submitter.har", "har", "submit claim", "submitter")
    n1 = db.one("SELECT COUNT(*) n FROM evidence WHERE app_id=?", (app_id,))["n"]
    r2 = load(db, app_id, "har/submitter.har", "har", "submit claim", "submitter")
    n2 = db.one("SELECT COUNT(*) n FROM evidence WHERE app_id=?", (app_id,))["n"]
    assert r1["status"] == "imported"
    assert r2["status"] == "duplicate"
    assert "already processed" in r2["message"]
    assert n1 == n2


def test_failed_import_preserves_prior_state(db, app_id):
    load(db, app_id, "har/submitter.har", "har", "submit claim", "submitter")
    n_before = db.one("SELECT COUNT(*) n FROM evidence WHERE app_id=?", (app_id,))["n"]
    res = importers.confirm(db, app_id, "broken.har", b'{"log": {"entries": "nope"}}',
                            {"kind": "har", "journey": "x", "role": "y"}, [])
    assert res["status"] == "failed"
    n_after = db.one("SELECT COUNT(*) n FROM evidence WHERE app_id=?", (app_id,))["n"]
    assert n_before == n_after
    cap = db.one("SELECT * FROM captures WHERE id=?", (res["capture_id"],))
    assert cap["status"] == "failed" and cap["error"]


def test_yaml_safe_loading_blocks_object_construction(db, app_id):
    malicious = b"roles: !!python/object/apply:os.system ['echo pwned']"
    res = importers.confirm(db, app_id, "evil.yaml", malicious,
                            {"kind": "notes"}, [])
    assert res["status"] == "failed"
    blob = _db_bytes(db)
    assert b"pwned" not in blob and b"os.system" not in blob


def test_openapi_external_ref_skipped_with_warning(db, app_id):
    doc = b"""
openapi: 3.0.3
info: {title: T, version: '1'}
servers: [{url: 'https://expenses.internal.example.com'}]
paths:
  /thing:
    get:
      operationId: getThing
      summary: Get a thing
      responses:
        '200': {description: ok}
      parameters:
        - $ref: 'https://evil.example.com/remote.yaml#/Param'
"""
    res = importers.confirm(db, app_id, "openapi_extref.yaml", doc,
                            {"kind": "openapi"}, [])
    assert res["status"] == "imported"
    cap = db.one("SELECT * FROM captures WHERE id=?", (res["capture_id"],))
    assert any("external $ref" in w for w in json.loads(cap["warnings"]))


def test_openapi_examples_stripped(db, app_id):
    load(db, app_id, "openapi/openapi.yaml", "openapi")
    blob = _db_bytes(db)
    assert b"SYNTH-ACCT-should-be-stripped" not in blob
    assert b"SYNTH-QEXAMPLE-scope" not in blob
    assert b"SYNTH-UUID-should-be-stripped" not in blob
    # parameter names survive
    assert b'"name": "scope"' in blob or b"'name': 'scope'" in blob or b"scope" in blob


def test_dom_excludes_values_inline_scripts_and_text(db, app_id):
    res = load(db, app_id, "dom/claim-form.html", "dom", "submit claim", "submitter",
               screen_url="https://expenses.internal.example.com/claims/new")
    assert res["status"] == "imported"
    blob = _db_bytes(db)
    for marker in (b"SYNTH-DRAFT-TEXT", b"<b>markup</b>", b"SYNTH-DEFAULT-AMOUNT",
                   b"SYNTH-INLINE-SECRET"):
        assert marker not in blob, f"DOM storage leaked {marker}"
    rows = db.query("SELECT payload FROM evidence WHERE category='screen'")
    payload = json.loads(rows[0]["payload"])
    names = {f["name"] for f in payload["forms"][0]["fields"]}
    assert {"title", "amount", "category", "expense_date", "justification",
            "receipt"} <= names


def test_notes_validation_failure_is_reported(db, app_id):
    bad = b"workflows:\n  - name: broken\n    steps: notalist\n"
    res = importers.confirm(db, app_id, "bad-notes.yaml", bad, {"kind": "notes"}, [])
    assert res["status"] == "failed"
    assert "steps" in res["error"]


def test_import_preview_shows_hosts_and_warnings(db, app_id):
    content = ( __import__("pathlib").Path(__file__).parent.parent
               / "fixtures/expenseflow/har/submitter.har").read_bytes()
    prev = importers.preview(db, app_id, "submitter.har", content,
                             {"kind": "har", "journey": "j", "role": "r"})
    assert "expenses.internal.example.com" in prev["suggested_first_party"]
    assert "cdn.jsdelivr.net" in prev["third_party_hosts"]
    assert prev["counts"]["entries"] == 10
    assert any("discarded" in w for w in prev["warnings"])
