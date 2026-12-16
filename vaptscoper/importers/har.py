"""HAR 1.2 importer. Field allowlist only: method, URL, status, MIME type and
page titles survive. Bodies, headers, cookies, post data, query values and
URL fragments are discarded before this module returns anything."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..config import MAX_HAR_ENTRIES
from ..sanitize import host_of, normalize_path, split_url
from .errors import ImporterError


@dataclass
class Parsed:
    evidence: list = field(default_factory=list)   # (category, item_key, payload)
    counts: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    hosts: set = field(default_factory=set)
    flags: list = field(default_factory=list)      # (item_type, item_ref, reason)


def parse(content: bytes, meta: dict, app: dict, route_templates: list[str]) -> Parsed:
    out = Parsed()
    try:
        doc = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ImporterError(f"invalid JSON: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("log"), dict):
        raise ImporterError("not a HAR document (missing 'log')")
    log = doc["log"]
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ImporterError("HAR log has no entries list")
    if len(entries) > MAX_HAR_ENTRIES:
        raise ImporterError(f"HAR has {len(entries)} entries; limit is {MAX_HAR_ENTRIES}")

    pages = {}
    for p in log.get("pages") or []:
        if isinstance(p, dict) and p.get("pageref"):
            pages[str(p["pageref"])] = str(p.get("title", ""))[:200]

    endpoints = {}   # (method, origin, normpath) -> payload
    assets = {}
    screens = {}
    n_bodies_discarded = 0

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            out.warnings.append(f"entry {idx}: not an object; skipped")
            continue
        req, resp = entry.get("request") or {}, entry.get("response") or {}
        url = str(req.get("url", ""))
        method = str(req.get("method", "GET")).upper()
        status = resp.get("status")
        try:
            status = int(status) if status is not None else None
        except (TypeError, ValueError):
            status = None
        mime = ""
        ctype = resp.get("content")
        if isinstance(ctype, dict):
            mime = str(ctype.get("mimeType", "")).split(";")[0].strip().lower()
        if "content" in resp or "postData" in req:
            n_bodies_discarded += 1

        origin, raw_path, qnames = split_url(url)
        host = host_of(url)
        if host:
            out.hosts.add(host)
        if not origin or not raw_path:
            out.warnings.append(f"entry {idx}: unparseable URL; skipped")
            continue

        norm_path, ambiguous = normalize_path(raw_path, route_templates)
        for _, raw_seg in ambiguous:
            ref = f"{method} {host}{norm_path}"
            reason = (f"path segment {raw_seg!r} in entry {idx} looks like an"
                      f" identifier but matches no conservative pattern; needs review")
            out.flags.append(("ambiguous_path", ref, reason))
            out.warnings.append(f"entry {idx}: {reason}")

        key = (method, origin, norm_path)
        ep = endpoints.setdefault(key, {
            "method": method, "origin": origin, "path": norm_path,
            "query_names": [], "statuses": [], "entries": [], "mime": mime or None,
            "screen": "",
        })
        ep["entries"].append(idx)
        if status is not None:
            ep["statuses"].append(status)
        for q in qnames:
            if q not in ep["query_names"]:
                ep["query_names"].append(q)
        pageref = entry.get("pageref")
        if pageref and str(pageref) in pages and not ep["screen"]:
            ep["screen"] = pages[str(pageref)]

        # Screen + asset observations for document-like GETs
        if method == "GET" and (mime in ("text/html", "application/xhtml+xml")
                                or (not mime and raw_path.endswith(("/", ".html")))):
            skey = (origin, norm_path)
            scr = screens.setdefault(skey, {"route": norm_path, "name": "",
                                            "origin": origin, "entries": []})
            scr["entries"].append(idx)
            title = pages.get(str(pageref), "") if pageref else ""
            if title and not scr["name"]:
                scr["name"] = title
        elif mime:
            kind = _asset_kind(mime, raw_path)
            if kind:
                akey = f"{origin}{norm_path}"
                a = assets.setdefault(akey, {"url": akey, "origin": origin,
                                             "path": norm_path, "kind": kind,
                                             "entries": []})
                a["entries"].append(idx)

    for (method, origin, norm_path), ep in endpoints.items():
        ep["statuses"] = sorted(set(ep["statuses"]))
        ep["query_names"] = sorted(ep["query_names"])
        out.evidence.append(("endpoint_obs",
                             f"{method}|{origin}|{norm_path}", ep))
    for (origin, norm_path), scr in screens.items():
        out.evidence.append(("screen", f"{origin}|{norm_path}", scr))
    for akey, a in assets.items():
        out.evidence.append(("asset", akey, a))

    out.counts = {
        "entries": len(entries),
        "endpoint_observations": len(endpoints),
        "screens": len(screens),
        "assets": len(assets),
        "response_bodies_discarded": n_bodies_discarded,
    }
    out.warnings.append(
        f"{n_bodies_discarded} request/response bodies, all headers, cookies,"
        " query values and fragments were discarded by the field allowlist")
    return out


def _asset_kind(mime: str, path: str) -> str:
    if mime in ("text/html", "application/xhtml+xml"):
        return ""
    if "javascript" in mime or path.endswith(".js"):
        return "script"
    mime_map = {"text/css": "stylesheet",
                "image/png": "image", "image/jpeg": "image", "image/svg+xml": "image",
                "image/gif": "image", "image/webp": "image",
                "font/woff2": "font", "font/woff": "font", "application/font-woff": "font",
                "application/json": "data", "text/json": "data"}
    return mime_map.get(mime, "other")
