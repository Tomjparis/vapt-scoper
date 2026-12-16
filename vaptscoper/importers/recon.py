"""Recon document importer: the structured result of a browser crawl or a
recorded session (page-to-API calls, technology signals, infrastructure).

The file is treated as untrusted like every other import: strings are
truncated, paths re-normalized, classifications recomputed, and anything
outside the schema is ignored."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .. import recon
from ..sanitize import normalize_path
from .errors import ImporterError

MAX_CALLS, MAX_PAGES, MAX_JS, MAX_HOSTS = 20_000, 3000, 2000, 200
PHASES = ("load", "scroll", "interact", "submit", "user")


@dataclass
class Parsed:
    evidence: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    hosts: set = field(default_factory=set)
    flags: list = field(default_factory=list)


def _s(value, limit=200) -> str:
    return " ".join(str(value if value is not None else "").split())[:limit]


def _names(value, limit=40) -> list[str]:
    return [_s(v, 60) for v in value[:limit]] if isinstance(value, list) else []


def parse(content: bytes, meta: dict, app: dict, route_templates: list[str]) -> Parsed:
    out = Parsed()
    try:
        doc = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ImporterError(f"invalid JSON: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("format") != "vaptscoper-recon":
        raise ImporterError("not a vaptscoper recon document")
    app_host = app["host"]

    seen = set()
    example_counts: dict = {}
    for c in (doc.get("calls") or [])[:MAX_CALLS]:
        if not isinstance(c, dict):
            continue
        parts = urlsplit(_s(c.get("origin"), 200))
        host = parts.netloc.lower()
        if not host:
            continue
        raw_path = _s(c.get("path"), 300) or "/"
        path, ambiguous = normalize_path(raw_path, route_templates)
        page, _ = normalize_path(_s(c.get("page"), 300) or "/", route_templates)
        phase = c.get("phase") if c.get("phase") in PHASES else "load"
        method = _s(c.get("method"), 10).upper() or "GET"
        status = c.get("status") if isinstance(c.get("status"), int) else 0
        mime = _s(c.get("mime"), 60).lower()
        out.hosts.add(host)
        for _, seg in ambiguous:
            out.flags.append(("ambiguous_path", f"{method} {host}{path}",
                              f"path segment {seg!r} looks like an identifier but matches no"
                              " conservative pattern; needs review"))
        # a concrete, requestable example of each template: an active deep scan
        # needs a real path to send, not "{id}"; capped per template like the
        # crawler itself caps how many same-shaped pages it visits. Checked
        # ahead of the page_call dedupe below, which collapses by template and
        # would otherwise hide every example but the first.
        api_kind = recon.classify_call(host, path, method, mime, app_host)
        if api_kind in ("app-api", "backend-api"):
            tkey = (method, host, path)
            ekey = f"example|{tkey}|{raw_path}"
            if ekey not in seen and example_counts.get(tkey, 0) < 2:
                seen.add(ekey)
                example_counts[tkey] = example_counts.get(tkey, 0) + 1
                out.evidence.append(("endpoint_example", ekey, {
                    "method": method, "origin": f"{parts.scheme or 'https'}://{host}",
                    "template": path, "example": raw_path}))

        key = f"{page}|{phase}|{method}|{host}|{path}|{status}"
        if key in seen:
            continue
        seen.add(key)
        out.evidence.append(("page_call", key, {
            "page": page, "phase": phase, "method": method,
            "origin": f"{parts.scheme or 'https'}://{host}", "path": path, "status": status,
            "mime": mime, "kind": api_kind,
            "vendor": (recon.vendor_of(host) or ("", ""))[0],
            "query_names": _names(c.get("query_names"), 20),
            "request_keys": _names(c.get("request_keys"), 60),
            "response_keys": _names(c.get("response_keys"), 60)}))

    for route, p in list((doc.get("pages") or {}).items())[:MAX_PAGES]:
        if isinstance(p, dict):
            norm, _ = normalize_path(_s(route, 300) or "/", route_templates)
            out.evidence.append(("page_content", norm, {
                "route": norm, "title": _s(p.get("title"), 200),
                "description": _s(p.get("description"), 300),
                "headings": _names(p.get("headings"), 12)}))

    techs = 0
    for t in (doc.get("technologies") or [])[:200]:
        if isinstance(t, dict) and t.get("name"):
            out.evidence.append(("tech_signal", _s(t["name"], 80), {
                "name": _s(t["name"], 80), "category": _s(t.get("category"), 60),
                "evidence": _names(t.get("evidence"), 6)}))
            techs += 1

    for host, info in list((doc.get("infra") or {}).items())[:MAX_HOSTS]:
        if isinstance(info, dict):
            tls = info.get("tls") if isinstance(info.get("tls"), dict) else None
            out.evidence.append(("infra_host", _s(host, 200).lower(), {
                "host": _s(host, 200).lower(), "ips": _names(info.get("ips"), 6),
                "cnames": _names(info.get("cnames"), 4), "ptr": _names(info.get("ptr"), 4),
                "hosting": _s(info.get("hosting"), 60),
                "tls": {k: (_names(v, 25) if isinstance(v, list) else _s(v, 120))
                        for k, v in tls.items()} if tls else None,
                "headers": {_s(k, 40): _s(v, 120) for k, v in
                            list((info.get("headers") or {}).items())[:20]}
                if isinstance(info.get("headers"), dict) else {}}))

    for value, script in list((doc.get("js_endpoints") or {}).items())[:MAX_JS]:
        out.evidence.append(("js_endpoint", _s(value, 220), {
            "value": _s(value, 220), "script": _s(script, 200)}))

    for d in (doc.get("discovery") or [])[:100]:
        if isinstance(d, dict) and d.get("path"):
            out.evidence.append(("discovery", _s(d["path"], 200), {
                "path": _s(d["path"], 200), "status": d.get("status") if isinstance(d.get("status"), int) else 0,
                "note": _s(d.get("note"), 200)}))

    for f in (doc.get("forms_submitted") or [])[:50]:
        if isinstance(f, dict):
            out.evidence.append(("form_submitted", f"{_s(f.get('page'))}|{_s(f.get('action'))}", {
                "page": _s(f.get("page"), 200), "action": _s(f.get("action"), 200),
                "method": _s(f.get("method"), 10), "fields": _names(f.get("fields"), 20)}))

    static = doc.get("static_call_count")
    if isinstance(static, int) and static >= 0:
        out.evidence.append(("recon_meta", "static", {"static_calls": static}))

    out.counts = {"calls": len(seen), "pages": len(doc.get("pages") or {}),
                  "technologies": techs, "hosts_profiled": len(doc.get("infra") or {}),
                  "js_endpoints": len(doc.get("js_endpoints") or {}),
                  "forms_submitted": len(doc.get("forms_submitted") or [])}
    out.warnings.append("recon evidence holds names and routes only: no bodies, header"
                        " values outside the allow-list, cookie values or query values")
    return out
