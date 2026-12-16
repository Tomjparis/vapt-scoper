"""An OpenAPI 3 document reconstructed from the API calls the crawl observed.

Only facts that were seen go in: paths, methods, status codes, query parameter
names, and the NAMES of request/response fields (types and values are unknown
and left unspecified). Treat it as a starting point for testing, not as the
owner's contract."""

from __future__ import annotations

import re
from urllib.parse import urlsplit


def _schema(keys: list[str]) -> dict:
    """Nested object schema from dotted key names such as data.items[].id."""
    root: dict = {"type": "object", "properties": {}}
    for key in keys:
        node = root
        for part in key.split("."):
            is_list = part.endswith("[]")
            name = part[:-2] if is_list else part
            if not name:                    # "[]" alone: the parent is an array
                node["type"] = "array"
                node = node.setdefault("items", {"type": "object", "properties": {}})
                continue
            child = node.setdefault("properties", {}).setdefault(name, {})
            if is_list:
                child["type"] = "array"
                child = child.setdefault("items", {"type": "object", "properties": {}})
            node = child
    return root


def build(snapshot: dict) -> dict:
    app = snapshot["app"]
    rc = snapshot.get("recon") or {}
    paths: dict = {}
    hosts: set = set()
    for a in rc.get("apis", []):
        host = urlsplit(a["origin"]).netloc
        hosts.add(a["origin"])
        key = a["path"]
        item = paths.setdefault(key, {"servers": [{"url": a["origin"]}]})
        if all(s["url"] != a["origin"] for s in item["servers"]):
            item["servers"].append({"url": a["origin"]})
        op = {
            "summary": f"Observed on {len(a['pages'])} page(s)",
            "x-observed-on-pages": a["pages"][:20],
            "x-triggered-when": a["phases"],
            "parameters": [{"name": n, "in": "query", "required": False, "schema": {}}
                           for n in a["query_names"]]
                          + [{"name": n, "in": "path", "required": True, "schema": {"type": "string"}}
                             for n in re.findall(r"\{(\w+)\??\}", a["path"])],
            "responses": {str(s): {"description": "observed"} for s in a["statuses"]}
                         or {"default": {"description": "observed"}},
        }
        if a["response_keys"] and "200" in op["responses"]:
            op["responses"]["200"]["content"] = {"application/json": {"schema": _schema(a["response_keys"])}}
        if a["request_keys"]:
            op["requestBody"] = {"content": {"application/json": {"schema": _schema(a["request_keys"])}}}
        item[a["method"].lower()] = op
    return {
        "openapi": "3.0.3",
        "info": {"title": f"{app['name']} (reconstructed from observed traffic)",
                 "version": snapshot["generated_at"][:10],
                 "description": "Built from a crawl. Contains only observed paths, status codes and"
                                " field names. Types, auth and validation rules are unknown."},
        "servers": [{"url": o} for o in sorted(hosts)[:1]] or [{"url": app["canonical_url"]}],
        "paths": dict(sorted(paths.items())),
    }
