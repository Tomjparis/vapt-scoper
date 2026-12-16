"""Normalize imported evidence into an inventory snapshot with per-claim
provenance. Observed evidence (captures) and documented evidence (owner
notes / OpenAPI) stay distinct; authorization is never inferred from what
was merely observed."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from urllib.parse import urlsplit

from .db import Database, row_to_dict, utcnow
from . import recon
from .sanitize import canonical_key, md_inline, normalize_path

SENSITIVE_OP_RE = re.compile(
    r"approve|reject|delete|export|transfer|payment|pay\b|admin|reset|escalat", re.I)


def _load_evidence(db: Database, app_id: str) -> list[dict]:
    rows = db.query(
        "SELECT e.capture_id, e.category, e.item_key, e.payload, c.journey,"
        " c.role, c.kind AS capture_kind, c.captured_at, c.created_at, c.source_label"
        " FROM evidence e JOIN captures c ON c.id = e.capture_id"
        " WHERE e.app_id = ? AND c.status = 'imported'"
        " ORDER BY e.category, e.item_key, e.capture_id", (app_id,))
    out = []
    superseded = _superseded_captures(db, app_id)
    for r in rows:
        if r["capture_id"] in superseded:
            continue
        d = dict(r)
        d["payload"] = _renormalize(d["category"], json.loads(d["payload"]))
        out.append(d)
    return out


_PATH_FIELDS = {"screen": ("route",), "endpoint_obs": ("path",), "asset": ("path",),
                "page_call": ("path", "page"), "page_content": ("route",)}


def _renormalize(category: str, payload: dict) -> dict:
    """Apply today's path rules to evidence stored under older ones, so improved
    normalization collapses old data too (it is idempotent)."""
    for field in _PATH_FIELDS.get(category, ()):
        if isinstance(payload.get(field), str):
            payload[field] = normalize_path(payload[field])[0]
    return payload


def _superseded_captures(db: Database, app_id: str) -> set[str]:
    """Re-recorded evidence supersedes its previous version, so analysis
    reflects the latest understanding:
    - har/dom: same kind+journey+role (a re-recorded journey replaces itself)
    - notes: the owner-notes document as a whole
    """
    groups: dict[tuple, list] = {}
    for r in db.query("SELECT id, kind, journey, role, captured_at, created_at"
                      " FROM captures WHERE app_id=? AND status='imported'"
                      " ORDER BY rowid", (app_id,)):
        if r["kind"] in ("har", "dom", "recon") and r["journey"]:
            key = (r["kind"], r["journey"], r["role"])
        elif r["kind"] == "notes":
            key = ("notes",)
        else:
            continue
        groups.setdefault(key, []).append(r)
    dead = set()
    for rows in groups.values():
        if len(rows) < 2:
            continue
        rows.sort(key=lambda r: (r["captured_at"] or "", r["created_at"] or ""))
        for r in rows[:-1]:
            dead.add(r["id"])
    return dead


def _aggregate_recon(ev: list[dict], app_host: str, tech: dict) -> dict:
    """Page-to-API map, technology, infrastructure and JavaScript-named
    endpoints, from recon evidence. Empty dict when no recon was imported."""
    cats = ("page_call", "page_content", "tech_signal", "infra_host", "js_endpoint",
            "discovery", "form_submitted", "recon_meta")
    if not any(r["category"] in cats for r in ev):
        return {}
    apis: dict = {}
    page_map: dict = defaultdict(list)
    vendors: dict = {}
    static_calls = sum(r["payload"]["static_calls"] for r in ev if r["category"] == "recon_meta")
    for r in ev:
        if r["category"] != "page_call":
            continue
        p = r["payload"]
        if p["kind"] == "static":
            static_calls += 1
            continue
        host = urlsplit(p["origin"]).netloc
        if p["kind"] in ("tracker", "vendor"):
            v = vendors.setdefault(p["vendor"] or host, {
                "vendor": p["vendor"] or host, "category": p["kind"], "hosts": set(),
                "calls": 0, "pages": set()})
            v["hosts"].add(host)
            v["calls"] += 1
            v["pages"].add(p["page"])
            continue
        k = (p["method"], p["origin"], p["path"])
        e = apis.setdefault(k, {
            "method": p["method"], "origin": p["origin"], "path": p["path"],
            "kind": p["kind"], "pages": set(), "phases": set(), "statuses": set(),
            "query_names": set(), "request_keys": set(), "response_keys": set()})
        e["pages"].add(p["page"])
        e["phases"].add(p["phase"])
        if p["status"]:
            e["statuses"].add(p["status"])
        e["query_names"].update(p["query_names"])
        e["request_keys"].update(p["request_keys"])
        e["response_keys"].update(p["response_keys"])
        if p["kind"] in ("app-api", "backend-api"):
            page_map[p["page"]].append(
                {"phase": p["phase"], "method": p["method"], "origin": p["origin"],
                 "path": p["path"], "status": p["status"]})
    api_list = sorted(({**e, "pages": sorted(e["pages"]), "phases": sorted(e["phases"]),
                        "statuses": sorted(e["statuses"]),
                        "query_names": sorted(e["query_names"]),
                        "request_keys": sorted(e["request_keys"])[:30],
                        "response_keys": sorted(e["response_keys"])[:30]}
                       for e in apis.values() if e["kind"] in ("app-api", "backend-api")),
                      key=lambda e: (e["origin"], e["path"], e["method"]))
    observed_paths = {urlsplit(e["origin"] + e["path"]).path for e in apis.values()}
    page_calls = {route: sorted({tuple(sorted(c.items())) for c in calls})
                  for route, calls in page_map.items()}
    page_calls = {route: [dict(t) for t in calls] for route, calls in sorted(page_calls.items())}

    for r in ev:
        if r["category"] == "tech_signal":
            p = r["payload"]
            t = tech.setdefault(p["name"], {"indicator": p["name"], "evidence": set(),
                                            "status": "observed"})
            t["category"] = p["category"]
            t["evidence"].update(p["evidence"])
    content = {r["payload"]["route"]: r["payload"] for r in ev if r["category"] == "page_content"}
    infra = sorted((r["payload"] for r in ev if r["category"] == "infra_host"),
                   key=lambda i: i["host"])
    js = []
    for r in ev:
        if r["category"] != "js_endpoint":
            continue
        value = r["payload"]["value"]
        path = urlsplit(value).path if "://" in value else value
        js.append({"value": value, "script": r["payload"]["script"],
                   "seen_firing": path in observed_paths})
    js.sort(key=lambda j: (j["seen_firing"], j["value"]))
    return {
        "apis": api_list, "page_calls": page_calls, "page_content": content,
        "vendors": sorted(({**v, "hosts": sorted(v["hosts"]), "pages": len(v["pages"])}
                           for v in vendors.values()), key=lambda v: (v["category"], v["vendor"])),
        "infra": infra, "js_endpoints": js,
        "discovery": sorted((r["payload"] for r in ev if r["category"] == "discovery"),
                            key=lambda d: d["path"]),
        "forms_submitted": [r["payload"] for r in ev if r["category"] == "form_submitted"],
        "static_calls": static_calls,
        "user_pages": sorted({r["payload"]["page"] for r in ev
                              if r["category"] == "page_call" and r["payload"]["phase"] == "user"}),
    }


def _cap_ref(row) -> str:
    return f"capture:{row['capture_id']}"


def build_snapshot(db: Database, app_id: str) -> dict:
    app_row = db.one("SELECT * FROM apps WHERE id=?", (app_id,))
    if not app_row:
        raise KeyError(f"unknown app: {app_id}")
    app = row_to_dict(app_row)
    ev = _load_evidence(db, app_id)
    route_templates = sorted({r["item_key"] for r in ev if r["category"] == "route_template"})

    captures = [row_to_dict(r) for r in db.query(
        "SELECT * FROM captures WHERE app_id=? ORDER BY created_at, id", (app_id,))]
    review_flags = [dict(r) for r in db.query(
        "SELECT item_type, item_ref, reason, status FROM review_flags"
        " WHERE app_id=? AND status='open' ORDER BY id", (app_id,))]

    # ---------------- endpoints: observed + documented, matched ------------
    obs_by_key: dict[str, list] = defaultdict(list)
    for r in ev:
        if r["category"] != "endpoint_obs":
            continue
        p = r["payload"]
        key = canonical_key(p["method"], p["origin"], p["path"])
        obs_by_key[key].append(r)

    ops_by_key: dict[str, list] = defaultdict(list)
    for r in ev:
        if r["category"] != "openapi_op":
            continue
        p = r["payload"]
        key = canonical_key(p["method"], p["origin"], p["path_template"])
        ops_by_key[key].append(r)
    # The same operation documented in several OpenAPI captures is not
    # ambiguous: the newest specification wins. Ambiguity is only when a
    # single document maps one canonical shape to several operations.
    for key, rows in list(ops_by_key.items()):
        latest = max(r["created_at"] or "" for r in rows)
        ops_by_key[key] = [r for r in rows if (r["created_at"] or "") == latest]

    endpoints: dict[tuple, dict] = {}
    for key, obs_rows in sorted(obs_by_key.items()):
        first = obs_rows[0]["payload"]
        ops = ops_by_key.get(key, [])
        if len(ops) == 1:
            match, template = "matched", ops[0]["payload"]["path_template"]
        elif len(ops) > 1:
            match, template = "ambiguous", None
        else:
            match, template = "unmatched", None
        dedupe_key = (first["method"], first["origin"], template or first["path"])
        ep = endpoints.setdefault(dedupe_key, {
            "method": first["method"], "origin": first["origin"],
            "path": template or first["path"],
            "template": template, "match": match, "mime": first.get("mime") or "",
            "purposes": [], "status_codes": set(), "journeys": set(),
            "roles": set(), "screens": set(), "evidence": [],
            "ambiguous_templates": sorted({o["payload"]["path_template"] for o in ops})
            if match == "ambiguous" else [],
        })
        for r in obs_rows:
            p = r["payload"]
            ep["status_codes"].update(p.get("statuses", []))
            ep["evidence"].append({"type": "har", "capture_id": r["capture_id"],
                                   "ref": f"entries {p.get('entries', [])}"})
            if r["journey"]:
                ep["journeys"].add(r["journey"])
                ep["purposes"].append({
                    "text": f"Observed during journey {r['journey']!r}",
                    "status": "observed", "source": _cap_ref(r)})
            if r["role"]:
                ep["roles"].add(r["role"])
            if p.get("screen"):
                ep["screens"].add(p["screen"])
        if len(ops) == 1:
            o = ops[0]["payload"]
            ep["evidence"].append({"type": "openapi", "capture_id": ops[0]["capture_id"],
                                   "ref": f"operationId {o['operation_id'] or '-'}"})
            if o.get("summary"):
                ep["purposes"].append({"text": o["summary"], "status": "documented",
                                       "source": _cap_ref(ops[0])})
            elif o.get("operation_id"):
                ep["purposes"].append({"text": o["operation_id"], "status": "documented",
                                       "source": _cap_ref(ops[0])})

    # documented-only operations
    for key, op_rows in sorted(ops_by_key.items()):
        covered = key in obs_by_key
        for r in op_rows:
            p = r["payload"]
            dk = (p["method"], p["origin"], p["path_template"])
            if covered or dk in endpoints:
                continue
            endpoints[dk] = {
                "method": p["method"], "origin": p["origin"], "path": p["path_template"],
                "template": p["path_template"], "match": "documented_only",
                "purposes": ([{"text": p["summary"], "status": "documented",
                               "source": _cap_ref(r)}] if p.get("summary") else []),
                "status_codes": set(p.get("response_codes", [])),
                "journeys": set(), "roles": set(), "screens": set(),
                "evidence": [{"type": "openapi", "capture_id": r["capture_id"],
                              "ref": f"operationId {p['operation_id'] or '-'}"}],
                "ambiguous_templates": [],
            }

    # ---------------- screens ----------------
    screens: dict[str, dict] = {}
    for r in ev:
        if r["category"] != "screen":
            continue
        p = r["payload"]
        skey = f"{p['origin']}|{p['route']}"
        s = screens.setdefault(skey, {"route": p["route"], "origin": p["origin"],
                                      "name": p.get("name", ""), "links": set(),
                                      "forms": [], "journeys": set(), "roles": set(),
                                      "evidence": []})
        s["links"].update(p.get("links", []))
        if p.get("name") and not s["name"]:
            s["name"] = p["name"]
        for form in p.get("forms", []):
            if form not in s["forms"]:
                s["forms"].append(form)
        if r["journey"]:
            s["journeys"].add(r["journey"])
        if r["role"]:
            s["roles"].add(r["role"])
        s["evidence"].append(r["capture_id"])

    # link endpoints to screens by route
    for ep in endpoints.values():
        for s in screens.values():
            if ep["origin"] == s["origin"] and (
                    ep["path"] == s["route"] or ep["template"] == s["route"]):
                ep["screens"].add(s["route"])

    # ---------------- workflows (documented) + step linkage ----------------
    workflows = []
    for r in ev:
        if r["category"] != "workflow":
            continue
        p = dict(r["payload"])
        for step in p["steps"]:
            ep_ref = None
            if step["endpoint_method"] and step["endpoint_path"]:
                norm, _ = normalize_path(step["endpoint_path"], route_templates)
                key = canonical_key(step["endpoint_method"], p.get("origin", "") or "",
                                    norm)
                key2 = canonical_key(step["endpoint_method"], app["host"] and
                                     f"https://{app['host']}", norm)
                for ep in endpoints.values():
                    ep_key1 = canonical_key(ep["method"], ep["origin"], ep["path"])
                    if key in (ep_key1, key2) or key2 == ep_key1:
                        ep_ref = f'{ep["method"]} {ep["path"]}'
                        ep.setdefault("workflow_refs", set()).add(p["name"])
                        if p.get("actor"):
                            ep["roles"].add(f"actor:{p['actor']}")
                        break
            step["endpoint_ref"] = ep_ref
            step["coverage"] = "observed" if ep_ref else "documented_only"
        observed = sum(1 for s in p["steps"] if s["coverage"] == "observed")
        p["coverage"] = {"observed_steps": observed, "total_steps": len(p["steps"])}
        p["evidence"] = [_cap_ref(r)]
        workflows.append(p)
    workflows.sort(key=lambda w: w["name"])

    # purposes from workflow linkage
    for r in ev:
        if r["category"] != "workflow":
            continue
        for step in r["payload"]["steps"]:
            if not step.get("endpoint_ref"):
                continue
            method, _, path = step["endpoint_ref"].partition(" ")
            for ep in endpoints.values():
                if ep["method"] == method and ep["path"] == path:
                    ep["purposes"].append({
                        "text": f"{r['payload']['name']}: {step['description']}",
                        "status": "documented", "source": _cap_ref(r)})
                    if step.get("screen"):
                        ep["screens"].add(step["screen"])

    # ---------------- assets / tech / components / misc ----------------
    app_host = app["host"]
    assets, tech = {}, {}
    for r in ev:
        if r["category"] == "asset":
            p = r["payload"]
            akey = f"{p['origin']}|{p['path']}"
            a = assets.setdefault(akey, {"origin": p["origin"], "path": p["path"],
                                         "kind": p["kind"], "evidence": []})
            a["evidence"].append(r["capture_id"])
        elif r["category"] == "tech":
            t = tech.setdefault(r["payload"]["indicator"],
                                {"indicator": r["payload"]["indicator"],
                                 "evidence": set(), "status": "observed"})
            t["evidence"].add(r["payload"]["evidence"])

    recon_out = _aggregate_recon(ev, app["host"], tech)

    components = []
    for r in ev:
        if r["category"] == "component":
            p = dict(r["payload"])
            p["evidence"] = [_cap_ref(r)]
            components.append(p)
    components.sort(key=lambda c: (c["kind"], c["name"]))

    roles_documented, observed_roles, role_desc = set(), set(), {}
    for r in ev:
        if r["category"] == "role":
            roles_documented.add(r["payload"]["role"])
            role_desc[r["payload"]["role"]] = r["payload"].get("description", "")
        elif r["role"]:
            observed_roles.add(r["role"])
    for w in workflows:
        if w.get("actor"):
            roles_documented.add(w["actor"])

    trust_boundaries, classifications, app_notes = [], [], []
    for r in ev:
        if r["category"] == "trust_boundary":
            trust_boundaries.append(dict(r["payload"], evidence=[_cap_ref(r)]))
        elif r["category"] == "classification":
            classifications.append(dict(r["payload"], evidence=[_cap_ref(r)]))
        elif r["category"] == "app_note":
            app_notes.append(r["payload"])
    app_note = app_notes[0] if app_notes else {}

    # ---------------- gaps ----------------
    gaps = []
    if not captures:
        gaps.append({"area": "evidence", "description": "No evidence imported yet"})
    if not app_note:
        gaps.append({"area": "documentation",
                     "description": "No owner notes imported; workflows, backend"
                                    " components and trust boundaries are unknown"})
    for w in workflows:
        if w["steps"] and w["coverage"]["observed_steps"] == 0:
            gaps.append({"area": "workflow",
                         "description": f"Workflow {w['name']!r} has no observed"
                                        " endpoint evidence"})
    for role in sorted(roles_documented - observed_roles):
        if role:
            gaps.append({"area": "role",
                         "description": f"Role {role!r} is documented but has no"
                                        " observed journey evidence"})
    for ep in endpoints.values():
        if ep["match"] == "ambiguous":
            gaps.append({"area": "endpoint",
                         "description": f"{ep['method']} {ep['origin']}{ep['path']}"
                                        " matches multiple OpenAPI operations; needs"
                                        " analyst disambiguation"})
    unmatched = [ep for ep in endpoints.values() if ep["match"] == "unmatched"]
    if unmatched:
        gaps.append({"area": "endpoint",
                     "description": f"{len(unmatched)} observed endpoint(s) match no"
                                    " OpenAPI operation (documented or unmatched)"})
    for f in review_flags:
        gaps.append({"area": "review", "description": f"{f['item_type']}: {f['reason']}"})

    def _ep_out(ep):
        purposes = [dict(zip(("text", "status", "source"), t))
                    for t in sorted({(p["text"], p["status"], p["source"])
                                     for p in ep["purposes"]})]
        evidence = [dict(zip(("type", "capture_id", "ref"), t))
                    for t in sorted({(e["type"], e["capture_id"], e["ref"])
                                     for e in ep["evidence"]})]
        return {
            "method": ep["method"], "origin": ep["origin"], "path": ep["path"],
            "template": ep["template"], "match": ep["match"],
            "purposes": purposes,
            "status_codes": sorted(ep["status_codes"]),
            "journeys": sorted(ep["journeys"]),
            "roles": sorted(r for r in ep["roles"] if not r.startswith("actor:")),
            "screens": sorted(ep["screens"]),
            "evidence": evidence,
            "ambiguous_templates": ep["ambiguous_templates"],
            "sensitive": bool(SENSITIVE_OP_RE.search(ep["path"])),
            "kind": recon.classify_call(urlsplit(ep["origin"]).netloc, ep["path"],
                                        ep["method"], ep.get("mime", ""), app["host"]),
        }

    endpoint_list = sorted((_ep_out(e) for e in endpoints.values()),
                           key=lambda e: (e["origin"], e["path"], e["method"]))

    own_screens = {k: s for k, s in screens.items()
                   if recon.in_family(urlsplit(s["origin"]).netloc, app["host"])}
    if own_screens:
        screens = own_screens          # drop challenge/widget iframes of other sites
    screens_out = sorted(
        ({"route": s["route"], "origin": s["origin"], "name": s["name"],
          "links": sorted(s["links"]), "forms": s["forms"],
          "journeys": sorted(s["journeys"]), "roles": sorted(s["roles"]),
          "evidence": sorted(set(s["evidence"]))} for s in screens.values()),
        key=lambda s: (s["origin"], s["route"]))
    assets_out = sorted(
        ({"origin": a["origin"], "path": a["path"], "kind": a["kind"],
          "party": "first" if (a["origin"].endswith(app_host)
                               or f".{app_host}" in a["origin"]) else "third",
          "evidence": sorted(set(a["evidence"]))} for a in assets.values()),
        key=lambda a: (a["party"], a["origin"], a["path"]))
    tech_out = sorted(
        ({"indicator": t["indicator"], "evidence": sorted(t["evidence"]),
          "status": t["status"], "category": t.get("category", "")} for t in tech.values()),
        key=lambda t: t["indicator"])

    snapshot = {
        "app": {k: app[k] for k in ("id", "name", "canonical_url", "host",
                                    "environment", "owner_team", "description",
                                    "expected_roles", "scope_note")},
        "generated_at": utcnow(),
        "route_templates": route_templates,
        "screens": screens_out,
        "endpoints": endpoint_list,
        "assets": assets_out,
        "tech": tech_out,
        "recon": recon_out,
        "components": components,
        "integrations": [c for c in components if c["kind"] == "integration"],
        "roles": {"documented": sorted(roles_documented),
                  "observed": sorted(observed_roles),
                  "descriptions": role_desc},
        "workflows": workflows,
        "trust_boundaries": sorted(trust_boundaries, key=lambda b: b["name"]),
        "classifications": sorted(classifications, key=lambda c: c["subject"]),
        "scope_note": app_note.get("scope_note", app.get("scope_note", "")),
        "sensitive_operations": app_note.get("sensitive_operations", []),
        "documented_business_rules": app_note.get("business_rules", []),
        "documented_description": app_note.get("description", ""),
        "captures": [{"id": c["id"], "kind": c["kind"], "journey": c["journey"],
                      "role": c["role"], "captured_at": c["captured_at"],
                      "source_label": c["source_label"], "status": c["status"]}
                     for c in captures],
        "review_flags": review_flags,
        "gaps": gaps,
        "coverage": {
            "screens": len(screens),
            "endpoints_total": len(endpoint_list),
            "endpoints_observed": sum(1 for e in endpoint_list
                                      if e["match"] in ("matched", "unmatched", "ambiguous")),
            "endpoints_matched": sum(1 for e in endpoint_list if e["match"] == "matched"),
            "endpoints_documented_only": sum(1 for e in endpoint_list
                                             if e["match"] == "documented_only"),
            "workflows": len(workflows),
            "workflow_steps_observed": sum(w["coverage"]["observed_steps"] for w in workflows),
            "workflow_steps_total": sum(w["coverage"]["total_steps"] for w in workflows),
            "roles_documented": len(roles_documented),
            "roles_observed": len(observed_roles),
            "captures": len([c for c in captures if c["status"] == "imported"]),
            "api_endpoints": len(recon_out.get("apis", [])),
            "third_party_services": len(recon_out.get("vendors", [])),
            "technologies": len(tech_out),
            "hosts_profiled": len(recon_out.get("infra", [])),
        },
    }
    return snapshot
