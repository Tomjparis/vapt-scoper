from vaptscoper.sanitize import (canonical_key, csv_cell, normalize_path,
                                 split_url, strip_sensitive_schema)


def test_numeric_and_uuid_segments_normalized():
    p, amb = normalize_path("/api/v1/claims/12345")
    assert p == "/api/v1/claims/{id}" and amb == []
    p, _ = normalize_path("/claims/0192d1b4-7c2e-7a3f-8b1d-9f4a2c6e5b01/receipts")
    assert p == "/claims/{id}/receipts"
    p, _ = normalize_path("/obj/5f2b9c1a3d4e5f6a7b8c9d0e1")
    assert p == "/obj/{id}"  # 24-hex ObjectId


def test_ambiguous_segment_flagged_not_silently_normalized():
    p, amb = normalize_path("/reports/Q3fx7")
    assert p == "/reports/{id?}"
    assert amb and amb[0][1] == "Q3fx7"
    # plain words are untouched
    p, amb = normalize_path("/manager/queue")
    assert p == "/manager/queue" and amb == []


def test_route_template_wins_with_named_params():
    p, _ = normalize_path("/api/v1/claims/abc-123/approve",
                          ["/api/v1/claims/{claimId}/approve"])
    assert p == "/api/v1/claims/{claimId}/approve"


def test_split_url_discards_fragment_and_query_values():
    origin, path, qnames = split_url(
        "https://EXAMPLE.com:443/a/b?token=SECRET&x=1&x=2#frag")
    assert origin == "https://example.com:443"
    assert path == "/a/b"
    assert qnames == ["token", "x"] and "SECRET" not in str(qnames)


def test_strip_sensitive_schema_removes_examples():
    schema = {"type": "object",
              "properties": {"acct": {"type": "string", "example": "SYNTH-ACCT-x",
                                      "default": "secret-default"}},
              "example": {"nested": "secret"}}
    out = strip_sensitive_schema(schema)
    assert "example" not in out and "default" not in out["properties"]["acct"]
    assert "example" not in out["properties"]["acct"]


def test_csv_formula_escape():
    assert csv_cell("=cmd|'/c calc'!A1").startswith("'")
    assert csv_cell("+2").startswith("'")
    assert csv_cell("-2").startswith("'")
    assert csv_cell("@name").startswith("'")
    assert csv_cell("normal") == "normal"


def test_canonical_key_collapses_template_and_id_segments():
    k1 = canonical_key("post", "https://a.example.com", "/c/{id}/approve")
    k2 = canonical_key("post", "https://a.example.com",
                       "/c/0192d1b4-7c2e-7a3f-8b1d-9f4a2c6e5b01/approve")
    assert k1 == k2
