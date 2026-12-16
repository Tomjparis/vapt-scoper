"""One self-contained HTML report (no external files, scripts or fonts), made
from the same snapshot as the Markdown bundle, optionally with the AI analysis.

Every imported string is escaped. The only script is a table filter."""

from __future__ import annotations

import ssl
import time
from collections import Counter, defaultdict
from html import escape as e
from urllib.parse import urlsplit

from . import changes, recon

CSS = """
:root{--ink:#1f2328;--mut:#59636e;--line:#d1d9e0;--bg:#f6f8fa;--acc:#0969da;--warn:#9a6700;--bad:#cf222e;--ok:#1a7f37}
*{box-sizing:border-box}body{font:15px/1.55 -apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);margin:0;background:#fff}
header{background:var(--bg);border-bottom:1px solid var(--line);padding:28px 0}
.wrap{max-width:1080px;margin:0 auto;padding:0 24px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:20px;margin:40px 0 10px;padding-top:8px;border-top:1px solid var(--line)}
h3{font-size:16px;margin:22px 0 6px}p{margin:8px 0}small,.mut{color:var(--mut)}
nav.toc{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:14px;font-size:14px}nav.toc a{color:var(--acc);text-decoration:none}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0}
.card{border:1px solid var(--line);border-radius:10px;padding:12px 14px}.card b{display:block;font-size:26px;line-height:1.1}
.card span{color:var(--mut);font-size:13px}
table{border-collapse:collapse;width:100%;font-size:13px;margin:10px 0}th,td{border:1px solid var(--line);padding:5px 8px;text-align:left;vertical-align:top;word-break:break-word}
th{background:var(--bg);position:sticky;top:0}code{background:var(--bg);border-radius:4px;padding:1px 4px;font-size:12.5px}
.obs{border-left:4px solid var(--line);padding:6px 12px;margin:10px 0;background:var(--bg);border-radius:0 8px 8px 0}
.obs.warn{border-color:var(--warn)}.obs.bad{border-color:var(--bad)}.obs.ok{border-color:var(--ok)}
.tag{display:inline-block;border:1px solid var(--line);border-radius:10px;padding:0 8px;font-size:12px;margin:0 4px 4px 0;background:#fff}
.box{max-height:460px;overflow:auto;border:1px solid var(--line);border-radius:8px}
details{margin:8px 0}summary{cursor:pointer;font-weight:600}
input.filter{width:100%;padding:6px 10px;border:1px solid var(--line);border-radius:6px;margin:6px 0;font:inherit}
.ai{border:1px solid #c8d7f2;background:#f5f9ff;border-radius:10px;padding:12px 16px;margin:12px 0}
svg{max-width:100%;height:auto;border:1px solid var(--line);border-radius:10px;background:#fff}
@media print{.filter,nav.toc{display:none}.box{max-height:none;overflow:visible}}
"""

JS = """
document.querySelectorAll('input.filter').forEach(function(i){
  i.addEventListener('input',function(){var q=i.value.toLowerCase();
    i.nextElementSibling.querySelectorAll('tbody tr').forEach(function(r){
      r.style.display=r.textContent.toLowerCase().indexOf(q)<0?'none':'';});});});
"""


def _table(headers, rows, filterable=False, limit=None, box=False) -> str:
    shown = rows if limit is None else rows[:limit]
    body = "".join("<tr>" + "".join(f"<td>{c if isinstance(c, _Raw) else e(str(c))}</td>"
                                    for c in r) + "</tr>" for r in shown)
    html = ("<table><thead><tr>" + "".join(f"<th>{e(h)}</th>" for h in headers)
            + f"</tr></thead><tbody>{body}</tbody></table>")
    if box:
        html = f'<div class="box">{html}</div>'
    if filterable:
        html = '<input class="filter" placeholder="Filter this table…">' + html
    if limit is not None and len(rows) > limit:
        html += f'<p><small>Showing {limit} of {len(rows)}. The full list is in endpoints.csv and the Markdown report.</small></p>'
    return html


class _Raw(str):
    """Marks a string as already-safe HTML."""


def _code(text) -> _Raw:
    return _Raw(f"<code>{e(str(text))}</code>")


# --------------------------------------------------------------- findings
def observations(snapshot) -> list[dict]:
    """Facts established by the crawl, each with why it matters. Nothing here is
    a guess: every line is computed from evidence."""
    rc = snapshot.get("recon") or {}
    host = snapshot["app"]["host"]
    out = []
    maps = [d for d in rc.get("discovery", []) if "source map" in d["note"]]
    if maps:
        out.append({"level": "bad", "title": f"{len(maps)} source map(s) are publicly readable",
                    "why": "Source maps let anyone rebuild the original front-end code, including"
                           " internal route names, API paths and comments.",
                    "detail": ", ".join(d["path"] for d in maps[:3])})
    docs = [d for d in rc.get("discovery", [])
            if any(k in d["note"] for k in ("OpenAPI", "Swagger", "API docs", "Actuator", "GraphQL"))]
    if docs:
        out.append({"level": "bad", "title": "API documentation or management endpoints respond",
                    "why": "These describe or control the backend and are normally not public.",
                    "detail": ", ".join(f"{d['path']} ({d['status']})" for d in docs)})
    main = next((i for i in rc.get("infra", []) if i["host"] in (host, "www." + host)
                 and i.get("headers")), None)
    if main:
        wanted = ("content-security-policy", "strict-transport-security", "x-frame-options",
                  "x-content-type-options", "referrer-policy", "permissions-policy")
        missing = [h for h in wanted if h not in main["headers"]]
        if missing:
            out.append({"level": "warn", "title": "Security headers missing on the main page",
                        "why": "These headers limit clickjacking, MIME sniffing and script injection.",
                        "detail": ", ".join(missing)})
        else:
            out.append({"level": "ok", "title": "All common security headers are present",
                        "why": "", "detail": ""})
    outside = sorted({urlsplit(a["origin"]).netloc for a in rc.get("apis", [])
                      if not recon.in_family(urlsplit(a["origin"]).netloc, host)})
    if outside:
        out.append({"level": "warn", "title": f"The app depends on {len(outside)} backend host(s) outside {host}",
                    "why": "Confirm with the owner that these are in scope for testing.",
                    "detail": ", ".join(outside)})
    unseen = [j for j in rc.get("js_endpoints", []) if not j["seen_firing"]]
    if unseen:
        out.append({"level": "warn", "title": f"{len(unseen)} route(s) named in JavaScript never fired",
                    "why": "Code paths the crawl did not reach, often admin, payment or logged-in features.",
                    "detail": ", ".join(j["value"] for j in unseen[:6])})
    soon = []
    for i in rc.get("infra", []):
        try:
            left = (ssl.cert_time_to_seconds(i["tls"]["not_after"]) - time.time()) / 86400
        except (TypeError, KeyError, ValueError):
            continue
        if left < 30:
            soon.append(f"{i['host']} ({int(left)} days)")
    if soon:
        out.append({"level": "warn", "title": "TLS certificate expires soon", "why": "",
                    "detail": ", ".join(soon)})
    trackers = [v for v in rc.get("vendors", []) if v["category"] == "tracker"]
    if trackers:
        out.append({"level": "", "title": f"{len(trackers)} analytics/advertising services load on the site",
                    "why": "They receive visitor data; relevant for privacy review, not for the app's own flows.",
                    "detail": ", ".join(v["vendor"] for v in trackers[:8])})
    if rc and not snapshot["app"].get("expected_roles") and not snapshot.get("roles", {}).get("observed"):
        out.append({"level": "", "title": "Only anonymous pages were mapped",
                    "why": "Logged-in features are not covered. Record a login session and re-crawl.",
                    "detail": ""})
    return out


# ---------------------------------------------------------------- diagram
def surface_svg(snapshot) -> str:
    """Pages (grouped by first path segment) -> the hosts whose APIs they call."""
    rc = snapshot.get("recon") or {}
    host = snapshot["app"]["host"]
    edges: Counter = Counter()
    for route, calls in rc.get("page_calls", {}).items():
        group = "/" + route.strip("/").split("/")[0] if route.strip("/") else "/ (home)"
        for c in calls:
            edges[(group, urlsplit(c["origin"]).netloc)] += 1
    if not edges:
        return ""
    group_w, host_w = Counter(), Counter()
    for (g, h), n in edges.items():
        group_w[g] += n
        host_w[h] += n
    groups = [g for g, _ in group_w.most_common(14)]
    hosts = [h for h, _ in host_w.most_common(12)]
    row = 30
    height = max(len(groups), len(hosts)) * row + 50
    gy = {g: 40 + i * row for i, g in enumerate(groups)}
    hy = {h: 40 + i * row for i, h in enumerate(hosts)}
    top = max(edges.values())
    parts = [f'<svg viewBox="0 0 960 {height}" role="img" aria-label="Pages and the backend hosts they call" '
             'xmlns="http://www.w3.org/2000/svg" font-family="sans-serif" font-size="12">',
             '<text x="20" y="22" font-weight="bold">Page group</text>',
             '<text x="640" y="22" font-weight="bold">Backend host</text>']
    for (g, h), n in sorted(edges.items()):
        if g in gy and h in hy:
            w = 1 + 5 * n / top
            parts.append(f'<path d="M 250 {gy[g]} C 450 {gy[g]}, 450 {hy[h]}, 630 {hy[h]}" fill="none" '
                         f'stroke="#9bb8e8" stroke-opacity="0.75" stroke-width="{w:.1f}"><title>{e(g)} → {e(h)}: {n} call(s)</title></path>')
    for g in groups:
        parts.append(f'<rect x="20" y="{gy[g] - 12}" width="230" height="24" rx="5" fill="#f6f8fa" stroke="#d1d9e0"/>'
                     f'<text x="30" y="{gy[g] + 4}">{e(g[:30])}</text>'
                     f'<text x="240" y="{gy[g] + 4}" text-anchor="end" fill="#59636e">{group_w[g]}</text>')
    for h in hosts:
        own = recon.in_family(h, host)
        fill, stroke = ("#ddf4ff", "#54aeff") if own else ("#fff8c5", "#d4a72c")
        parts.append(f'<rect x="630" y="{hy[h] - 12}" width="310" height="24" rx="5" fill="{fill}" stroke="{stroke}"/>'
                     f'<text x="640" y="{hy[h] + 4}">{e(h[:44])}</text>'
                     f'<text x="930" y="{hy[h] + 4}" text-anchor="end" fill="#59636e">{host_w[h]}</text>')
    parts.append(f'<text x="20" y="{height - 8}" fill="#59636e">Blue: hosts under {e(host)}. Yellow: other hosts the app'
                 f' depends on. Line width and numbers: API calls observed.</text></svg>')
    return "".join(parts)


# ------------------------------------------------------------------- page
def render(snapshot: dict, ai: dict | None = None, prev: dict | None = None) -> str:
    a, cov = snapshot["app"], snapshot["coverage"]
    rc = snapshot.get("recon") or {}
    S = []                      # (anchor, title, html)

    cards = [(cov["screens"], "pages"), (cov["api_endpoints"], "first-party & backend APIs"),
             (cov["hosts_profiled"], "hosts profiled"), (cov["technologies"], "technologies"),
             (cov["third_party_services"], "third-party services")]
    summary = ""
    if ai and ai.get("ungrounded"):
        summary += ('<div class="obs warn"><b>Not found in the evidence</b><br>The AI mentioned '
                    + e(", ".join(ai["ungrounded"])) + ", but the crawl never saw these. Treat statements about them as unverified.</div>")
    if ai:
        summary += f'<div class="ai"><b>In short.</b> {e(ai["executive_summary"])}<br><small>Written by the local AI model {e(ai["model"])}; check it before relying on it.</small></div>'
    summary += '<div class="cards">' + "".join(
        f'<div class="card"><b>{n}</b><span>{e(label)}</span></div>' for n, label in cards) + "</div>"
    obs = observations(snapshot)
    if obs:
        summary += "<h3>Notable observations</h3>" + "".join(
            f'<div class="obs {o["level"]}"><b>{e(o["title"])}</b>'
            + (f'<br>{e(o["why"])}' if o["why"] else "")
            + (f'<br><small>{e(o["detail"])}</small>' if o["detail"] else "") + "</div>" for o in obs)
    S.append(("summary", "Summary", summary))

    if prev is not None and (snapshot.get("recon") or prev.get("recon")):
        diff = changes.compare(snapshot, prev)
        body = ('<p class="mut">Compared with the previous report (' + e(prev["generated_at"][:16])
                + " UTC). Items not seen this time are not confirmed removals: a different crawl can miss things that still exist.</p>")
        for d in diff:
            body += f"<h3>{e(d['what'].capitalize())}</h3>"
            for label, items in (("Now present" if d.get("headers") else "New", d["added"]),
                                 ("No longer present" if d.get("headers") else "Not seen this time", d["not_seen"])):
                if items:
                    body += (f"<p><b>{label} ({len(items)}):</b> "
                             + " ".join(f"<code>{e(i)}</code>" for i in items[:40])
                             + (f" +{len(items) - 40} more" if len(items) > 40 else "") + "</p>")
        S.append(("changes", "What changed since the previous report", body if diff else body + "<p>No changes.</p>"))

    if rc:
        rows = [[_code(r), c["title"], c["description"], "; ".join(c["headings"][:3])]
                for r, c in rc["page_content"].items() if c["title"] or c["headings"]]
        body = '<p class="mut">What the site says about itself, from public page titles, descriptions and headings.</p>'
        if ai:
            body += f'<div class="ai"><p>{e(ai["how_the_site_works"])}</p><p><b>Who uses it:</b> {e(", ".join(ai["user_types"]))}</p></div>'
        body += _table(["Page", "Title", "Description", "Headings"], rows, filterable=True, limit=80, box=True)
        S.append(("purpose", "What the application is for", body))

    flows = ""
    if ai and ai["flows"]:
        for f in ai["flows"]:
            steps = "".join(
                f"<li>{e(s['action'])}" + ("".join(f" <code>{e(x['label'])}</code>" for x in s["evidence"])
                                           or ' <small>(assumed)</small>') + "</li>" for s in f["steps"])
            flows += (f"<h3>{e(f['name'])} <span class='tag'>{e(f['actor'])}</span>"
                      + (f" <span class='tag'>{e(f['support'])}</span>" if f.get("support")
                         else "" if f["verified"] else " <span class='tag'>unverified</span>")
                      + f"</h3><ol>{steps}</ol>")
        flows = '<p class="mut">Interpreted by AI from the evidence; each step cites a page or API call the crawl saw.</p>' + flows
    elif snapshot["workflows"]:
        flows = "".join(f"<h3>{e(w['name'])}</h3><ol>" + "".join(f"<li>{e(s['description'])}</li>" for s in w["steps"])
                        + "</ol>" for w in snapshot["workflows"])
    else:
        flows = '<p class="mut">No business flows yet. Run the AI report, import owner notes, or record a logged-in session.</p>'
    S.append(("flows", "Business flows", flows))

    if rc:
        by_cat = defaultdict(list)
        for t in snapshot["tech"]:
            by_cat[t.get("category") or "Other"].append(t)
        tech = "".join(f"<h3>{e(cat)}</h3>" + "".join(
            f'<span class="tag" title="{e("; ".join(t["evidence"][:3]))}">{e(t["indicator"])}</span>'
            for t in items) for cat, items in sorted(by_cat.items()))
        tech += _table(["Technology", "Category", "Evidence"],
                       [[t["indicator"], t.get("category", ""), "; ".join(t["evidence"][:3])] for t in
                        sorted(snapshot["tech"], key=lambda t: (t.get("category", ""), t["indicator"]))],
                       box=True)
        S.append(("tech", "Technology stack", tech))

        infra = surface_svg(snapshot)
        rows = []
        for i in rc["infra"]:
            tls, hdr = i.get("tls") or {}, i.get("headers") or {}
            rows.append([i["host"], ", ".join(i["ips"][:3]) or "-", i.get("hosting") or "-",
                         hdr.get("server") or hdr.get("via") or "-",
                         (tls.get("issuer", "") + " · until " + tls.get("not_after", "")) if tls else "-"])
        infra += _table(["Host", "IP addresses", "Hosting / CDN", "Server", "TLS certificate"], rows)
        S.append(("infra", "Backend servers & infrastructure", infra))

        apis = [[x["method"], _code(urlsplit(x["origin"]).netloc + x["path"]),
                 f"{len(x['pages'])} page(s)", ", ".join(x["phases"]),
                 ",".join(map(str, x["statuses"])), ", ".join(x["request_keys"][:5]) or "-",
                 ", ".join(x["response_keys"][:5]) or "-"] for x in rc["apis"]]
        S.append(("apis", "API catalogue", '<p class="mut">When: load = on page load, scroll, interact = after a click, submit = after a form, user = recorded session. Fields are names only.</p>'
                  + _table(["Method", "Endpoint", "Used by", "When", "Status", "Sends", "Returns"], apis, filterable=True, box=True)))

        pc = "".join(f"<details><summary><code>{e(route)}</code> · {len(calls)} call(s)</summary><ul>"
                     + "".join(f"<li><b>{e(c['phase'])}</b> {e(c['method'])} {e(urlsplit(c['origin']).netloc + c['path'])}</li>"
                               for c in calls[:30]) + "</ul></details>"
                     for route, calls in list(rc["page_calls"].items())[:150])
        S.append(("bypage", "API calls by page and trigger", pc or "<p>None observed.</p>"))

        S.append(("vendors", "Third-party services", _table(
            ["Service", "Type", "Hosts", "Calls", "Pages"],
            [[v["vendor"], v["category"], ", ".join(v["hosts"][:3]), v["calls"], v["pages"]]
             for v in rc["vendors"]], box=True)))
        js = [[_code(j["value"]), "yes" if j["seen_firing"] else "no", j["script"].split("/")[-1][:48]]
              for j in rc["js_endpoints"]]
        S.append(("js", "Routes named in JavaScript", '<p class="mut">Pattern matches in the site\'s scripts, mixing API paths and front-end page routes. Routes that never fired are the ones the crawl did not exercise.</p>'
                  + _table(["Route", "Seen firing", "Script"], js, filterable=True, limit=300, box=True)))

    if ai and ai["test_priorities"]:
        pr = "".join(f"<h3>{n}. {e(p['area'])}</h3><p>{e(p['why'])}</p><ul>"
                     + "".join(f"<li>{e(t)}</li>" for t in p["what_to_test"]) + "</ul>"
                     for n, p in enumerate(ai["test_priorities"], 1))
        pr += "<h3>Questions for the application owner</h3><ul>" + "".join(
            f"<li>{e(q)}</li>" for q in ai["open_questions"]) + "</ul>"
        S.append(("test", "What to test first", '<p class="mut">Suggestions from the AI, not confirmed vulnerabilities.</p>' + pr))

    gaps = "".join(f"<li><b>{e(g['area'])}:</b> {e(g['description'])}</li>" for g in snapshot["gaps"][:40])
    S.append(("gaps", "Evidence gaps", f"<ul>{gaps}</ul>" if gaps else "<p>None recorded.</p>"))

    toc = "".join(f'<a href="#{k}">{e(t)}</a>' for k, t, _ in S)
    sections = "".join(f'<section id="{k}"><h2>{e(t)}</h2>{h}</section>' for k, t, h in S)
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{e(a["name"])} — application surface report</title>'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><style>{CSS}</style></head><body>'
            f'<header><div class="wrap"><h1>{e(a["name"])}</h1><div class="mut">{e(a["canonical_url"])} · {e(a["environment"])} · generated {e(snapshot["generated_at"][:16])} UTC</div>'
            f'<nav class="toc">{toc}</nav></div></header><main class="wrap">{sections}</main><script>{JS}</script></body></html>')
