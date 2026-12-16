"""What changed in the application surface between two report snapshots.

Absence is never reported as removal: a smaller or different crawl can miss
things that still exist, so "not seen this time" is the strongest claim made."""

from __future__ import annotations

from urllib.parse import urlsplit

SECURITY_HEADERS = ("content-security-policy", "strict-transport-security", "x-frame-options",
                    "x-content-type-options", "referrer-policy", "permissions-policy")


def _sets(snapshot: dict) -> dict[str, set]:
    rc = snapshot.get("recon") or {}
    host = snapshot["app"]["host"]
    main = next((i.get("headers") or {} for i in rc.get("infra", [])
                 if i["host"] in (host, "www." + host) and i.get("headers")), {})
    return {
        "pages": set(rc.get("page_content", {})) | {s["route"] for s in snapshot["screens"]},
        "APIs": {f"{a['method']} {urlsplit(a['origin']).netloc}{a['path']}" for a in rc.get("apis", [])},
        "third-party services": {v["vendor"] for v in rc.get("vendors", [])},
        "hosts": {i["host"] for i in rc.get("infra", [])},
        "technologies": {t["indicator"] for t in snapshot.get("tech", [])},
        "exposed files and docs": {d["path"] for d in rc.get("discovery", [])},
        "routes named in JavaScript": {j["value"] for j in rc.get("js_endpoints", [])},
        "security headers present": {h for h in SECURITY_HEADERS if h in main},
    }


def compare(cur: dict, prev: dict) -> list[dict]:
    """[{what, added, not_seen}] for every dimension where something differs."""
    now, before = _sets(cur), _sets(prev)
    out = []
    for what in now:
        added, gone = sorted(now[what] - before[what]), sorted(before[what] - now[what])
        if what == "security headers present":
            # losing a header is a regression, gaining one is an improvement
            if added or gone:
                out.append({"what": what, "added": added, "not_seen": gone, "headers": True})
        elif added or gone:
            out.append({"what": what, "added": added, "not_seen": gone})
    return out


def render_markdown(cur: dict, prev: dict, limit: int = 40) -> list[str]:
    diff = compare(cur, prev)
    L = ["", "## Application surface changes", "",
         "_Items not seen this time are not confirmed removals: a different crawl can miss"
         " things that still exist._", ""]
    if not diff:
        return L + ["No changes in pages, APIs, hosts, technologies or exposed files.", ""]
    for d in diff:
        L.append(f"### {d['what'].capitalize()}")
        for label, items in (("New", d["added"]), ("Not seen this time", d["not_seen"])):
            if d.get("headers"):
                label = {"New": "Now present", "Not seen this time": "No longer present"}[label]
            if items:
                shown = ", ".join(f"`{i}`" for i in items[:limit])
                more = f" (+{len(items) - limit} more)" if len(items) > limit else ""
                L.append(f"- **{label} ({len(items)}):** {shown}{more}")
        L.append("")
    return L
