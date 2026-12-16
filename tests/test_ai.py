from vaptscoper import ai, reports


def fake_chat(system, user, schema):
    if schema is ai.FLOW_SCHEMA:
        return {"purpose": "Expenses at /login and /invented-page on ghost.example.com", "user_types": ["manager"], "flows": [
            {"name": "Login", "actor": "user",
             "steps": [{"action": "Open login", "evidence": ["P1", "P999"]}]},
            {"name": "Made up", "actor": "user",
             "steps": [{"action": "Buy a boat", "evidence": ["A999"]}]}]}
    return {"executive_summary": "Summary <script>", "how_the_site_works": "Works",
            "test_priorities": [{"area": "Auth", "why": "w", "what_to_test": ["t"],
                                 "evidence": ["P1"]}],
            "open_questions": ["q?"]}


def test_ai_report_drops_invented_evidence(db, loaded_app, tmp_path):
    made = reports.generate_bundle(db, loaded_app, out_root=str(tmp_path))
    snapshot = ai.load_snapshot(db, loaded_app, made["version"])

    result = ai.write_ai_report(snapshot, made["dir"], chat=fake_chat)

    login, invented = result["flows"]
    assert "/invented-page" in result["ungrounded"] and "ghost.example.com" in result["ungrounded"]
    assert "/login" not in result["ungrounded"]
    assert [e["id"] for e in login["steps"][0]["evidence"]] == ["P1"]
    assert login["verified"] and not invented["verified"]
    text = (tmp_path / loaded_app / "v1" / "ai-report.md").read_text()
    assert "weak: mostly assumed" in text and "What to test first" in text
    assert login["support"] == "pages seen, no API activity observed"   # cites a page only
