"""Versioned, reproducible report bundles rendered from an analysis snapshot.

Artifacts per version: report.md, data-flow.mmd, endpoints.csv,
vapt-handoff.md, changes.md (only when a prior baseline exists).
The full snapshot JSON is stored with every version, so any artifact can be
re-rendered deterministically from the same evidence snapshot."""

from __future__ import annotations

import csv
import io
import json
import os
import zipfile

from .analysis import build_snapshot
from . import changes, htmlreport, openapi_gen, recon
from .db import Database, utcnow
from .sanitize import csv_cell, md_inline, mermaid_label, safe_node_id

MAX_DIAGRAM_SCREENS, MAX_DIAGRAM_ENDPOINTS = 60, 120
MAX_DETAILED_SCREENS = 120
MAX_CHANGE_ITEMS = 60
MAX_CATALOG_ROWS = 300
MAX_GAP_REVIEW = 25
MAX_LIST = 40
_PAGE_JOURNEY = __import__("re").compile(r"^crawl(?: \(logged in\))? \S+/")


def _real_journeys(journeys) -> list[str]:
    """Hide the per-page journey labels a crawl creates (one per page)."""
    return [j for j in journeys if not _PAGE_JOURNEY.match(j)]


def _gap_lines(gaps) -> list[str]:
    """Gaps as bullets; thousands of per-path review items are summarised."""
    review = [g for g in gaps if g["area"] == "review"]
    out = [f"- **{g['area']}:** {g['description']}" for g in gaps if g["area"] != "review"]
    out += [f"- **{g['area']}:** {g['description']}" for g in review[:MAX_GAP_REVIEW]]
    if len(review) > MAX_GAP_REVIEW:
        out.append(f"- **review:** … and {len(review) - MAX_GAP_REVIEW} more path segments that"
                   " look like identifiers but match no known pattern (see the review flags in"
                   " the database)")
    return out
ARTIFACTS = ("report.html", "report.md", "data-flow.mmd", "endpoints.csv",
             "vapt-handoff.md", "changes.md", "openapi-observed.json")


def _table(headers, rows) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "|" + "---|" * len(headers)]
    for row in rows:
        lines.append("| " + " | ".join(md_inline(c) for c in row) + " |")
    return "\n".join(lines)


def _primary_purpose(ep) -> dict:
    if not ep["purposes"]:
        return {"text": "", "status": "unknown"}
    doc = [p for p in ep["purposes"] if p["status"] == "documented"]
    return doc[0] if doc else ep["purposes"][0]


def _purpose_summary(ep) -> str:
    chosen = _primary_purpose(ep)
    if not chosen["text"]:
        return ""
    suffix = "" if chosen["status"] == "documented" else f" ({chosen['status']})"
    return chosen["text"] + suffix


def _surface_sections(snapshot) -> list[str]:
    """Report sections built from recon evidence: what the app is for, tech,
    infrastructure, and which APIs fire on which page and when."""
    rc = snapshot["recon"]
    host = snapshot["app"]["host"]
    L = []

    L += ["## 2. What the application is for (observed pages)", "",
          "Taken from public page titles, descriptions and headings. This is what the"
          " site says about itself; see the AI report for an interpretation.", ""]
    rows = [[route, c["title"], c["description"], "; ".join(c["headings"][:4])]
            for route, c in rc["page_content"].items() if c["title"] or c["headings"]]
    L += [_table(["Page", "Title", "Description", "Headings"], rows[:60] or [["-"] * 4]), ""]
    if len(rows) > 60:
        L += [f"_{len(rows) - 60} more pages are listed in section {{SCREENS}}._", ""]
    if rc["user_pages"]:
        L += ["### Recorded user journey", "",
              "Pages visited by a person in record mode: " + ", ".join(f"`{p}`" for p in rc["user_pages"]), ""]

    L += ["## 3. Technology stack", ""]
    if snapshot["tech"]:
        rows = sorted(([t.get("category") or "Other", t["indicator"], "; ".join(t["evidence"][:3])]
                       for t in snapshot["tech"]), key=lambda r: (r[0], r[1]))
        L += [_table(["Category", "Technology", "Evidence"], rows), ""]
        L += ["Detected from response headers, cookie names, JavaScript globals, page markup"
              " and loaded scripts. Versions are not reported unless the site announces them.", ""]
    else:
        L += ["_No technology detected._", ""]

    L += ["## 4. Backend servers & infrastructure", ""]
    if rc["infra"]:
        rows = []
        for i in rc["infra"]:
            tls = i.get("tls") or {}
            hdr = i.get("headers") or {}
            rows.append([i["host"], ", ".join(i["ips"]) or "-",
                         ", ".join(i["cnames"]) or "-", i.get("hosting") or "-",
                         hdr.get("server") or hdr.get("via") or "-",
                         f"{tls.get('issuer', '-')} until {tls.get('not_after', '-')}" if tls else "-"])
        L += [_table(["Host", "IP addresses", "CNAME", "Hosting / CDN", "Server header",
                      "TLS certificate"], rows), ""]
        app_hdr = next((i["headers"] for i in rc["infra"] if i["host"] in (host, "www." + host)), {})
        wanted = ("strict-transport-security", "content-security-policy", "x-frame-options",
                  "x-content-type-options", "referrer-policy", "permissions-policy")
        L += ["**Security headers on the main page:** "
              + ", ".join(f"{h} {'present' if h in app_hdr else 'MISSING'}" for h in wanted), ""]
        extra = [i for i in rc["infra"] if (i.get("tls") or {}).get("sans")]
        sans = sorted({s for i in extra for s in i["tls"]["sans"]} - {i["host"] for i in rc["infra"]})
        if sans:
            L += ["**Other names on the TLS certificates (possible related hosts):** "
                  + ", ".join(sans[:40]), ""]
    else:
        L += ["_No infrastructure data collected._", ""]
    if rc["discovery"]:
        L += ["### Well-known files and API documentation found", "",
              _table(["Path", "Status", "Note"], [[d["path"], d["status"], d["note"]]
                                                  for d in rc["discovery"]]), ""]

    L += ["## 5. API catalogue (first-party and backend)", ""]
    if rc["apis"]:
        rows = []
        for e in rc["apis"]:
            pages = e["pages"]
            shown = ", ".join(pages[:3]) + (f" (+{len(pages) - 3} more)" if len(pages) > 3 else "")
            rows.append([e["method"], e["origin"], e["path"], shown, ", ".join(e["phases"]),
                         ",".join(map(str, e["statuses"])) or "-",
                         ", ".join(e["request_keys"][:8]) or "-",
                         ", ".join(e["response_keys"][:8]) or "-"])
        L += [_table(["Method", "Host", "Path", "Triggered on pages", "When", "Status",
                      "Request fields", "Response fields"], rows), ""]
        L += ["Phases: `load` = fired while the page loaded; `scroll` = on scrolling;"
              " `interact` = after a click; `submit` = after submitting a form; `user` ="
              " during a recorded session. Fields are key names only, never values.", ""]
    else:
        L += ["_No API calls observed._", ""]

    L += ["## 6. API calls by page and trigger", ""]
    for route, calls in list(rc["page_calls"].items())[:80]:
        L += [f"### `{route}`", ""]
        for phase in ("load", "scroll", "interact", "submit", "user"):
            hit = [c for c in calls if c["phase"] == phase]
            if hit:
                L.append(f"- **{phase}:** " + "; ".join(
                    f"{c['method']} {c['origin'].split('://')[-1]}{c['path']}" for c in hit[:12]))
        L.append("")
    if rc["forms_submitted"]:
        L += ["### Forms submitted with dummy data", "",
              _table(["Page", "Form action", "Method", "Fields"],
                     [[f["page"], f["action"], f["method"], ", ".join(f["fields"])]
                      for f in rc["forms_submitted"]]), ""]

    L += ["## 7. Third-party services", ""]
    if rc["vendors"]:
        L += [_table(["Service", "Type", "Hosts", "Calls", "Pages"],
                     [[v["vendor"], v["category"], ", ".join(v["hosts"][:3]), v["calls"], v["pages"]]
                      for v in rc["vendors"]]), ""]
        L += [f"{rc['static_calls']} static file requests (scripts, images, fonts) were left out.", ""]
    else:
        L += ["_None observed._", ""]

    L += ["## 8. Endpoints named in JavaScript", ""]
    unseen = [j for j in rc["js_endpoints"] if not j["seen_firing"]]
    if rc["js_endpoints"]:
        L += [f"{len(rc['js_endpoints'])} route-like strings (API paths and front-end page routes) were"
              f" found inside the site's scripts;"
              f" {len(unseen)} of them never fired during the crawl. Those are the places"
              " where untested functionality is most likely. These are pattern matches, not"
              " confirmed endpoints.", ""]
        L += [_table(["Route found in script", "Seen firing", "Script"],
                     [[j["value"], "yes" if j["seen_firing"] else "no", j["script"].split("/")[-1][:50]]
                      for j in rc["js_endpoints"][:200]]), ""]
    else:
        L += ["_No scripts were analysed._", ""]
    return L


def _renumber(lines: list[str]) -> list[str]:
    """Number the top-level sections in order; {SCREENS} names the site inventory."""
    import re
    out, n, screens_no = [], 0, None
    for line in lines:
        m = re.match(r"^## (?:\d+\. )?(.*)$", line)
        if m and not line.startswith("## Appendix"):
            n += 1
            if m.group(1).startswith("Site & DOM inventory"):
                screens_no = n
            line = f"## {n}. {m.group(1)}"
        out.append(line)
    return [l.replace("{SCREENS}", str(screens_no or "")) for l in out]


# ---------------------------------------------------------------- report.md
def render_report(snapshot) -> str:
    a, cov = snapshot["app"], snapshot["coverage"]
    L = [f"# Application Inventory & VAPT Scoping Report — {a['name']}", ""]
    L += [f"- **Environment:** {a['environment']}",
          f"- **Canonical URL:** {a['canonical_url']}",
          f"- **Owner / team:** {a['owner_team'] or 'unknown'}",
          f"- **Report generated (UTC):** {snapshot['generated_at']}",
          f"- **App ID:** `{a['id']}`", ""]

    desc = snapshot.get("documented_description") or a["description"] or ""
    L += ["## 1. Executive brief", ""]
    if desc:
        L += [desc, ""]
    roles = snapshot["roles"]
    wf_names = ", ".join(w["name"] for w in snapshot["workflows"]) or "not documented"
    L += [f"This application serves roles: {', '.join(roles['documented']) or 'unknown'}."
          f" Documented business workflows: {wf_names}.", ""]
    L += [_table(["Metric", "Value"], [
        ["Screens observed", cov["screens"]],
        ["Endpoints (total)", cov["endpoints_total"]],
        ["Endpoints observed in captures", cov["endpoints_observed"]],
        ["Endpoints matched to OpenAPI", cov["endpoints_matched"]],
        ["Endpoints documented only (unobserved)", cov["endpoints_documented_only"]],
        ["Workflows documented", cov["workflows"]],
        ["Workflow steps with observed endpoint evidence",
         f"{cov['workflow_steps_observed']} / {cov['workflow_steps_total']}"],
        ["Roles documented / observed", f"{cov['roles_documented']} / {cov['roles_observed']}"],
        ["Evidence captures", cov["captures"]]]), ""]

    surface = snapshot.get("recon")
    if surface:
        L += [f"The crawl mapped {cov['screens']} pages and {cov['api_endpoints']} first-party or"
              f" backend API endpoints on {cov['hosts_profiled']} hosts, using"
              f" {cov['technologies']} detected technologies and {cov['third_party_services']}"
              " third-party services.", ""]
        L += _surface_sections(snapshot)

    L += ["## 2. Business workflows", ""]
    if not snapshot["workflows"]:
        L += ["_No documented workflows. Import owner notes to populate this section._", ""]
    for w in snapshot["workflows"]:
        cov_s = w["coverage"]
        L += [f"### {w['name']}  ", ""]
        L += [f"- **Actor:** {w.get('actor') or 'unknown'}",
              f"- **Entry point:** {w.get('entry') or 'unknown'}",
              f"- **Observed step coverage:** {cov_s['observed_steps']}/{cov_s['total_steps']}",
              f"- **Provenance:** {', '.join(w['evidence'])}", ""]
        rows = [[s["order"], s["description"], s["screen"],
                 (s["endpoint_method"] + " " + s["endpoint_path"]).strip() or "-",
                 s.get("endpoint_ref") or "-", s["coverage"]] for s in w["steps"]]
        L += [_table(["#", "Step", "Screen", "Documented endpoint", "Resolved to",
                      "Evidence status"], rows), ""]
        for br in w.get("business_rules", []):
            L.append(f"- Business rule (documented): {br}")
        for dx in w.get("data_exchanges", []):
            L.append(f"- Data exchange (documented): {dx}")
        L.append("")

    L += ["## 3. Site & DOM inventory (observed)", ""]
    if not snapshot["screens"]:
        L += ["_No screens observed._", ""]
    detailed = snapshot["screens"][:MAX_DETAILED_SCREENS]
    for s in detailed:
        n_fields = sum(len(f["fields"]) for f in s["forms"])
        L += [f"### `{s['route']}`{(' — ' + s['name']) if s['name'] else ''}", ""]
        L += [f"- Forms: {len(s['forms'])} ({n_fields} fields) · Links: {len(s['links'])}"
              f" · Journeys: {', '.join(_real_journeys(s['journeys'])) or '-'} · Roles: {', '.join(s['roles']) or '-'}",
              f"- Provenance: {join_ids(s['evidence'])}", ""]
        for form in s["forms"]:
            fields = ", ".join(f"{f['name']} ({f['type']})" for f in form["fields"]) or "none"
            L.append(f"  - Form `{form['method']} {form['action']}` on {form['action_origin']}"
                     f" → fields: {fields}")
        L.append("")

    rest = snapshot["screens"][MAX_DETAILED_SCREENS:]
    if rest:
        L += [f"### {len(rest)} more pages (compact list)", "",
              _table(["Route", "Title", "Forms", "Links"],
                     [[s["route"], s["name"], len(s["forms"]), len(s["links"])] for s in rest]), ""]
    L += ["## 4. Frontend assets (observed)", ""]
    first = [x for x in snapshot["assets"] if x["party"] == "first"]
    third = [x for x in snapshot["assets"] if x["party"] == "third"]
    if len(first) + len(third) > 120:
        by_origin: dict = {}
        for x in first + third:
            by_origin[(x["party"], x["origin"])] = by_origin.get((x["party"], x["origin"]), 0) + 1
        L += [f"{len(first) + len(third)} assets observed; summarised by origin (the full list"
              " is in the stored snapshot).", "",
              _table(["Party", "Origin", "Assets"],
                     [[p + "-party", o, n] for (p, o), n in sorted(by_origin.items())]), ""]
    else:
        L += [_table(["Party", "Kind", "Origin", "Path", "Provenance"],
                     [["first-party", x["kind"], x["origin"], x["path"], join_ids(x["evidence"])]
                      for x in first] +
                     [["third-party", x["kind"], x["origin"], x["path"], join_ids(x["evidence"])]
                      for x in third] or [["-", "-", "-", "-", "-"]]), ""]
    L += ["Third-party origins are recorded for scoping; they are out of scope"
          " unless the engagement brief says otherwise.", ""]
    L += ["### Technology indicators", ""]
    if snapshot["tech"] and not surface:
        L += [_table(["Indicator", "Evidence", "Status"],
                     [[t["indicator"], "; ".join(t["evidence"]), t["status"]]
                      for t in snapshot["tech"]]), ""]
    elif surface:
        L += ["See the technology stack section above.", ""]
    else:
        L += ["_No technology indicators observed._", ""]

    L += ["## 5. Endpoint catalog", ""]
    rows = []
    noise = ("static", "tracker", "vendor")
    hidden = sum(1 for ep in snapshot["endpoints"] if ep.get("kind") in noise)
    if hidden:
        L += [f"{hidden} static-file and third-party requests are left out here and listed in"
              " `endpoints.csv`.", ""]
    for ep in snapshot["endpoints"]:
        if ep.get("kind") in noise:
            continue
        rows.append([ep["method"], ep["origin"], ep["path"],
                     _purpose_summary(ep), ",".join(map(str, ep["status_codes"])) or "-",
                     ep["match"], ", ".join(_real_journeys(ep["journeys"])) or "-",
                     ", ".join(r for r in ep["roles"] if not r.startswith("actor:")) or "-",
                     "; ".join(f"{e['type']}:{e['capture_id']} {e['ref']}"
                               for e in ep["evidence"])])
    L += [_table(["Method", "Origin", "Path / template", "Business purpose",
                  "Status codes", "Match", "Journeys", "Observed roles", "Evidence"],
                 rows[:MAX_CATALOG_ROWS] or [["-"] * 9]), ""]
    if len(rows) > MAX_CATALOG_ROWS:
        L += [f"{len(rows) - MAX_CATALOG_ROWS} more rows are in `endpoints.csv`.", ""]
    L += ["Observed roles come from journey labels; they are **not**"
          " authorization rules. Verified authorization checks are part of the"
          " human-led VAPT, not this inventory.", ""]

    L += ["## 6. Backend components & integrations (documented)", ""]
    if snapshot["components"]:
        L += [_table(["Kind", "Name", "Host", "Classification", "Description", "Provenance"],
                     [[c["kind"], c["name"], c.get("host", ""), c.get("classification", ""),
                       c.get("description", ""), join_ids(c["evidence"])]
                      for c in snapshot["components"]]), ""]
    else:
        L += ["_No documented backend components. Externally observed origins"
              " are listed in section 4._", ""]
    L += ["## 7. Data flow & trust boundaries", ""]
    if snapshot["trust_boundaries"]:
        L += [_table(["Boundary", "From", "To", "Classification", "Provenance"],
                     [[b["name"], b.get("from", ""), b.get("to", ""),
                       b.get("classification", ""), join_ids(b["evidence"])]
                      for b in snapshot["trust_boundaries"]]), ""]
    else:
        L += ["_No documented trust boundaries._", ""]
    if snapshot["classifications"]:
        L += [_table(["Data subject", "Classification", "Provenance"],
                     [[c["subject"], c["classification"], join_ids(c["evidence"])]
                      for c in snapshot["classifications"]]), ""]
    L += ["See `data-flow.mmd` for Mermaid diagrams. Inferred flows are drawn"
          " dashed and labelled.", ""]

    L += ["## 8. Evidence gaps & review items", ""]
    if snapshot["gaps"]:
        L += _gap_lines(snapshot["gaps"])
    else:
        L.append("- None recorded.")
    L += ["", "## 9. Evidence provenance", ""]
    prov_rows = [[c["id"], c["kind"], c["journey"], c["role"], c["captured_at"],
                  c["source_label"], c["status"]] for c in snapshot["captures"]
                 if not _PAGE_JOURNEY.match(c["journey"])]
    page_caps = len(snapshot["captures"]) - len(prov_rows)
    L += [_table(["Capture", "Kind", "Journey", "Role", "Captured at", "Source", "Status"],
                 prov_rows[:MAX_LIST * 2] or [["-"] * 7]), ""]
    if page_caps or len(prov_rows) > MAX_LIST * 2:
        L += [f"Plus {page_caps} per-page captures and {max(0, len(prov_rows) - MAX_LIST * 2)}"
              " more captures, listed in the stored snapshot.", ""]
    if snapshot.get("documented_business_rules"):
        L += ["## Appendix: documented business rules", ""]
        for r in snapshot["documented_business_rules"]:
            L.append(f"- {r}")
        L.append("")
    return "\n".join(_renumber(L) if surface else L)


def join_ids(ids) -> str:
    return ", ".join(f"`{i}`" for i in ids) or "-"


# ------------------------------------------------------------- data-flow.mmd
def render_dataflow(snapshot) -> str:
    taken: set[str] = set()
    ids: dict[str, str] = {}

    def node(key, label):
        if key in ids:
            return ids[key]
        nid = safe_node_id(key, taken)
        ids[key] = nid
        return nid

    def label_of(key) -> str:
        return key.split(":", 1)[1] if ":" in key else key

    L = ["%%{init: {'flowchart': {'htmlLabels': false}}}%%", "flowchart LR"]
    # a large crawl would produce an unreadable diagram: keep the pages named by
    # workflows plus the first ones, and only real first-party/backend endpoints
    wanted = {w.get("entry") for w in snapshot["workflows"]} | {
        st.get("screen") for w in snapshot["workflows"] for st in w["steps"]}
    screens = sorted(snapshot["screens"], key=lambda s: s["route"] not in wanted)[:MAX_DIAGRAM_SCREENS]
    endpoints = [e for e in snapshot["endpoints"]
                 if e.get("kind") not in ("static", "tracker", "vendor")][:MAX_DIAGRAM_ENDPOINTS]

    for role in snapshot["roles"]["documented"] or snapshot["roles"]["observed"]:
        nid = node(f"role:{role}", role)
        L.append(f'    {nid}["{mermaid_label(label_of(f"role:{role}"))}"]')
    screen_ids = {}
    for s in screens:
        nid = node(f"screen:{s['route']}", s["name"] or s["route"])
        screen_ids[s["route"]] = nid
        L.append(f'    {nid}(["{mermaid_label(s["name"] or s["route"])}"])')
    comp_ids = {}
    for c in snapshot["components"]:
        nid = node(f"comp:{c['name']}", c["name"])
        comp_ids[c["name"]] = nid
        if c["kind"] in ("service", "queue"):
            L.append(f'    {nid}(["{mermaid_label(c["name"])}\\n{c["kind"]}"])')
        else:
            L.append(f'    {nid}[("{mermaid_label(c["name"])}\\n{c["kind"]}")]' )
    ep_ids = {}
    for ep in endpoints:
        nid = node(f"ep:{ep['method']} {ep['path']}", "")
        ep_ids[f"{ep['method']} {ep['path']}"] = nid
        L.append(f'    {nid}[/"{mermaid_label(ep["method"] + " " + ep["path"])}"/]')

    # declare journey nodes once
    journey_names = sorted({jr for ep in endpoints for jr in ep["journeys"]})
    for jr in journey_names:
        nid = node(f"journey:{jr}", jr)
        L.append(f'    {nid}(("{mermaid_label(jr)}"))')

    edges = []

    def add_edge(src, dst, status, label):
        if src and dst and src in ids.values() and dst in ids.values() and src != dst:
            edges.append((src, dst, status, label))

    for w in snapshot["workflows"]:
        actor = w.get("actor") or "unknown actor"
        actor_nid = node(f"role:{actor}", actor)
        base = actor_nid
        if w.get("entry") and w["entry"] in screen_ids:
            add_edge(actor_nid, screen_ids[w["entry"]], "documented", "entry")
            base = screen_ids[w["entry"]]
        for step in w["steps"]:
            target = None
            if step.get("endpoint_ref") in ep_ids:
                target = ep_ids[step["endpoint_ref"]]
            elif step.get("screen") in screen_ids:
                target = screen_ids[step["screen"]]
            if target:
                add_edge(base, target, "documented", step["description"])
        for comp in w.get("components") or []:
            if comp in comp_ids:
                add_edge(base, comp_ids[comp], "documented", w["name"])

    mapped = {step.get("endpoint_ref") for w in snapshot["workflows"] for step in w["steps"]}
    for ep in endpoints:
        ref = f"{ep['method']} {ep['path']}"
        if ref in mapped or ep["match"] == "documented_only":
            continue
        for jr in ep["journeys"][:1] or ["unattributed"]:
            src = node(f"journey:{jr}", jr)
            add_edge(src, ep_ids[ref], "inferred",
                     "observed; not mapped to a documented workflow")

    # trust boundaries drawn between matching named nodes
    node_labels = {}
    for key, nid in ids.items():
        node_labels.setdefault(label_of(key).lower(), nid)
    for b in snapshot["trust_boundaries"]:
        bn = safe_node_id("boundary:" + b["name"], taken)
        L.append(f'    {bn}{{"{mermaid_label(b["name"])}\\nboundary"}}')
        src = node_labels.get((b.get("from") or "").lower())
        dst = node_labels.get((b.get("to") or "").lower())
        if src and dst:
            add_edge(src, bn, "documented", "crosses boundary")
            add_edge(bn, dst, "documented", b.get("classification", ""))

    seen = set()
    inferred_targets = set()
    for src, dst, status, label in edges:
        if status == "inferred":
            inferred_targets.add(dst)
    for src, dst, status, label in edges:
        key = (src, dst, label)
        if key in seen:
            continue
        seen.add(key)
        style = "-.->" if status == "inferred" else "-->"
        lab = f'|"{mermaid_label(label)}"|' if label else ""
        L.append(f"    {src} {style} {lab} {dst}")
    if inferred_targets:
        L.append("    classDef inferred stroke-dasharray: 5 5;")
        L.append("    class " + ",".join(sorted(inferred_targets)) + " inferred")
    L.append("")
    return "\n".join(L)


# -------------------------------------------------------------- endpoints.csv
def render_endpoints_csv(snapshot) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["method", "origin", "path", "path_template", "match",
                "business_purpose", "purpose_status", "status_codes",
                "screens", "journeys", "observed_roles", "sensitive",
                "evidence", "kind"])
    for ep in snapshot["endpoints"]:
        purpose = _primary_purpose(ep)
        w.writerow([csv_cell(ep["method"]), csv_cell(ep["origin"]),
                    csv_cell(ep["path"]), csv_cell(ep["template"] or ""),
                    csv_cell(ep["match"]),
                    csv_cell(purpose["text"]),
                    csv_cell(purpose["status"]),
                    csv_cell(",".join(map(str, ep["status_codes"]))),
                    csv_cell("; ".join(ep["screens"])), csv_cell("; ".join(ep["journeys"])),
                    csv_cell("; ".join(r for r in ep["roles"] if not r.startswith("actor:"))),
                    "yes" if ep["sensitive"] else "no",
                    csv_cell("; ".join(f"{e['type']}:{e['capture_id']}:{e['ref']}"
                                       for e in ep["evidence"])),
                    csv_cell(ep.get("kind", ""))])
    return buf.getvalue()


# ------------------------------------------------------------ vapt-handoff.md
def render_handoff(snapshot, prev_snapshot=None) -> str:
    a = snapshot["app"]
    L = [f"# VAPT Handoff — {a['name']} ({a['environment']})", ""]
    L += ["## 1. Approved scope (as entered by the analyst)", ""]
    L += [snapshot.get("scope_note") or "_No scope note supplied._", ""]
    L += ["## 2. Role × workflow coverage matrix", ""]
    roles = sorted(set(snapshot["roles"]["documented"]) | set(snapshot["roles"]["observed"]))
    header = ["Workflow"] + roles + ["Step coverage"]
    rows = []
    ep_roles = {f"{e['method']} {e['path']}": {r for r in e["roles"]
                                               if not r.startswith("actor:")}
                for e in snapshot["endpoints"]}
    for wf in snapshot["workflows"]:
        row = [wf["name"]]
        linked = {s.get("endpoint_ref") for s in wf["steps"] if s.get("endpoint_ref")}
        observed_roles: set = set()
        for ref in linked:
            observed_roles |= ep_roles.get(ref, set())
        for role in roles:
            if wf.get("actor") == role:
                cell = "actor (documented)"
            elif role in observed_roles:
                cell = "observed"
            else:
                cell = "—"
            row.append(cell)
        row.append(f"{wf['coverage']['observed_steps']}/{wf['coverage']['total_steps']}")
        rows.append(row)
    for jr in _real_journeys(sorted({c["journey"] for c in snapshot["captures"] if c["journey"]})):
        if not any(w["name"] == jr for w in snapshot["workflows"]):
            rows.append([f"observed journey: {jr}"] +
                        ["observed" if r in {c["role"] for c in snapshot["captures"]
                                            if c["journey"] == jr} else "—" for r in roles] + ["n/a"])
    L += [_table(header, rows or [["-"] * (len(roles) + 2)]), ""]
    L += ["Coverage legend: `actor (documented)` = owner notes name this role as the"
          " workflow actor; `observed` = a capture labelled with this role reached"
          " endpoints linked to the workflow; `—` = no evidence.", ""]

    L += ["## 3. Sensitive operations", ""]
    sens = [ep for ep in snapshot["endpoints"] if ep["sensitive"]]
    ops = list(snapshot.get("sensitive_operations") or [])
    if ops:
        for o in ops:
            L.append(f"- (documented) {o}")
    sens = [ep for ep in sens if ep.get("kind") not in ("static", "tracker", "vendor")]
    for ep in sens[:MAX_LIST]:
        L.append(f"- (inferred from path) {ep['method']} {ep['origin']}{ep['path']}"
                 f" — {_purpose_summary(ep)}")
    if len(sens) > MAX_LIST:
        L.append(f"- … and {len(sens) - MAX_LIST} more path-based matches (see `endpoints.csv`, column `sensitive`)")
    if not ops and not sens:
        L.append("- None identified.")
    L += ["", "## 4. Missing evidence & gaps", ""]
    L += _gap_lines(snapshot["gaps"])
    L += ["", "## 5. Questions for the testing team", ""]
    for q in _questions(snapshot):
        L.append(f"- [ ] {q}")
    L += ["", "## 6. Out of scope / third-party", ""]
    third = sorted({x["origin"] for x in snapshot["assets"] if x["party"] == "third"})
    if third:
        for t in third[:MAX_LIST * 2]:
            L.append(f"- {t} (third-party origin observed in captures; excluded from"
                     " first-party scope unless approved)")
    else:
        L.append("- None observed.")
    L.append("")
    return "\n".join(L)


def _questions(snapshot) -> list[str]:
    qs = []
    gaps = snapshot["gaps"]
    if any(g["area"] == "role" for g in gaps):
        qs.append("Which roles lack recorded journeys, and can those journeys be"
                  " captured before testing starts?")
    if any(g["area"] == "workflow" for g in gaps):
        qs.append("Which documented workflows have no captured traffic, and why"
                  " (no access, low usage, or missing captures)?")
    if any(g["area"] == "endpoint" and "ambiguous" in g["description"] for g in gaps):
        qs.append("Can the app owner disambiguate the endpoints that match multiple"
                  " OpenAPI operations?")
    if any(g["area"] == "endpoint" and "no OpenAPI" in g["description"] for g in gaps):
        qs.append("Are the observed-but-undocumented endpoints intentionally public,"
                  " or should they be blocked/deprecated?")
    if snapshot["trust_boundaries"]:
        qs.append("Are the documented trust boundaries (and the data classifications"
                  " that cross them) still accurate?")
    if any(g["area"] == "review" for g in gaps):
        qs.append("Can the app owner confirm the routes flagged as ambiguous path"
                  " identifiers (see Evidence gaps)?")
    if not qs:
        qs.append("No open questions generated; confirm scope and roles with the"
                  " application owner.")
    return qs


# --------------------------------------------------------------- changes.md
OBSERVED_MATCHES = ("matched", "unmatched", "ambiguous")


def _endpoint_set(snapshot) -> dict[str, dict]:
    return {f"{e['method']}|{e['origin']}|{e['path']}": e for e in snapshot["endpoints"]}


def _observed_keys(snapshot) -> set[str]:
    return {f"{e['method']}|{e['origin']}|{e['path']}" for e in snapshot["endpoints"]
           if e["match"] in OBSERVED_MATCHES}


def render_changes(snapshot, prev) -> str:
    cur, old = _endpoint_set(snapshot), _endpoint_set(prev)
    cur_obs, old_obs = _observed_keys(snapshot), _observed_keys(prev)
    added = sorted(set(cur) - set(old))
    gone = sorted(old_obs - cur_obs)  # observed before, not exercised now
    cur_screens = {f"{s['origin']}|{s['route']}" for s in snapshot["screens"]}
    old_screens = {f"{s['origin']}|{s['route']}" for s in prev["screens"]}
    cur_int = {c["name"] for c in snapshot["integrations"]}
    old_int = {c["name"] for c in prev["integrations"]}

    L = [f"# Evidence Changes — {snapshot['app']['name']} ({snapshot['app']['environment']})",
         "",
         f"Baseline: evidence snapshot `{prev['generated_at']}` → current: "
         f"`{snapshot['generated_at']}`", ""]
    L += ["## Endpoints", ""]
    added = [k for k in added if cur[k].get("kind") not in ("static", "tracker", "vendor")]
    if added:
        L.append("### Newly observed or documented")
        for k in added[:MAX_CHANGE_ITEMS]:
            e = cur[k]
            L.append(f"- `{k}` ({e['match']}) — {_purpose_summary(e)}")
        if len(added) > MAX_CHANGE_ITEMS:
            L.append(f"- … and {len(added) - MAX_CHANGE_ITEMS} more")
    else:
        L.append("### Newly observed or documented: none")
    L.append("")
    if gone:
        L.append("### Present in baseline, absent from latest evidence")
        L.append("_Absence from the latest evidence is NOT a confirmed removal —"
                 " it may simply not have been exercised in these captures._")
        for k in gone[:MAX_CHANGE_ITEMS]:
            e = old[k]
            L.append(f"- `{k}` ({e['match']}, last seen in evidence from baseline)")
        if len(gone) > MAX_CHANGE_ITEMS:
            L.append(f"- … and {len(gone) - MAX_CHANGE_ITEMS} more")
    else:
        L.append("### Present in baseline, absent from latest evidence: none")
    L += ["", "## Screens", ""]
    s_add = sorted(cur_screens - old_screens)
    s_gone = sorted(old_screens - cur_screens)
    def _short(items):
        shown = ", ".join(f"`{s}`" for s in items[:MAX_CHANGE_ITEMS])
        return (shown + (f" … and {len(items) - MAX_CHANGE_ITEMS} more"
                         if len(items) > MAX_CHANGE_ITEMS else "")) if items else "none"
    L.append("Added: " + _short(s_add))
    L.append("Absent from latest evidence (not confirmed removals): " + _short(s_gone))
    L += ["", "## Integrations", ""]
    i_add, i_gone = sorted(cur_int - old_int), sorted(old_int - cur_int)
    L.append("Added: " + (", ".join(i_add) if i_add else "none"))
    L.append("Absent from latest evidence (not confirmed removals): "
             + (", ".join(i_gone) if i_gone else "none"))
    api_now = [c for c in snapshot["captures"] if c["kind"] == "openapi"]
    api_prev = [c for c in prev["captures"] if c["kind"] == "openapi"]
    if api_now or api_prev:
        L += ["", "## API documentation", ""]
        L.append(f"OpenAPI captures at baseline: {len(api_prev)}; at current: {len(api_now)}."
                 " Operation-level additions/removals are listed above by match status"
                 " `documented_only` vs `unmatched`.")
    if snapshot.get("recon") or prev.get("recon"):
        L += changes.render_markdown(snapshot, prev)
    L.append("")
    return "\n".join(L)


# ----------------------------------------------------------------- bundling
def render_bundle(snapshot, prev_snapshot=None) -> dict[str, str]:
    arts = {
        "report.html": htmlreport.render(snapshot, prev=prev_snapshot),
        "report.md": render_report(snapshot),
        "data-flow.mmd": render_dataflow(snapshot),
        "endpoints.csv": render_endpoints_csv(snapshot),
        "vapt-handoff.md": render_handoff(snapshot, prev_snapshot),
    }
    if (snapshot.get("recon") or {}).get("apis"):
        arts["openapi-observed.json"] = json.dumps(openapi_gen.build(snapshot), indent=2)
    if prev_snapshot is not None:
        arts["changes.md"] = render_changes(snapshot, prev_snapshot)
    return arts


def generate_bundle(db: Database, app_id: str, out_root: str | None = None) -> dict:
    """Build a snapshot, store it as a new version, render artifacts."""
    snapshot = build_snapshot(db, app_id)
    prev_row = db.one(
        "SELECT version, snapshot FROM report_versions WHERE app_id=?"
        " ORDER BY version DESC LIMIT 1", (app_id,))
    prev_snapshot = json.loads(prev_row["snapshot"]) if prev_row else None
    version = (prev_row["version"] + 1) if prev_row else 1
    artifacts = render_bundle(snapshot, prev_snapshot)
    db.execute(
        "INSERT INTO report_versions (app_id, version, created_at, snapshot)"
        " VALUES (?,?,?,?)",
        (app_id, version, utcnow(), json.dumps(snapshot, sort_keys=True)))
    base = out_root or "data/reports"
    vdir = os.path.join(base, app_id, f"v{version}")
    os.makedirs(vdir, exist_ok=True)
    for name, text in artifacts.items():
        with open(os.path.join(vdir, name), "w", encoding="utf-8") as fh:
            fh.write(text)
    zip_path = os.path.join(vdir, "bundle.zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in artifacts:
            zf.write(os.path.join(vdir, name), arcname=name)
    return {"app_id": app_id, "version": version, "dir": vdir, "zip": zip_path,
            "artifacts": sorted(artifacts), "snapshot": snapshot,
            "has_changes": prev_snapshot is not None}


def compare_versions(db: Database, app_id: str, base_v: int, head_v: int) -> str:
    def snap(v):
        row = db.one("SELECT snapshot FROM report_versions WHERE app_id=? AND version=?",
                     (app_id, v))
        if not row:
            raise KeyError(f"no report version {v} for app {app_id}")
        return json.loads(row["snapshot"])
    return render_changes(snap(head_v), snap(base_v))
