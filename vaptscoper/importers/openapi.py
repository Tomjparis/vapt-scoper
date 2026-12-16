"""OpenAPI 3.x importer (JSON or YAML via safe_load — no arbitrary object
construction). $ref is resolved only within the supplied document; external
references are skipped with a warning. example/default/examples values are
stripped from every schema before storage."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

import yaml

from ..config import HTTP_METHODS, MAX_OPENAPI_OPS, MAX_REF_COUNT, MAX_REF_DEPTH
from ..sanitize import host_of, split_url, strip_sensitive_schema
from .errors import ImporterError


@dataclass
class Parsed:
    evidence: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    hosts: set = field(default_factory=set)
    flags: list = field(default_factory=list)


class _RefResolver:
    def __init__(self, root, warnings):
        self.root = root
        self.warnings = warnings
        self.used = 0

    def resolve(self, node, depth=0):
        if depth > MAX_REF_DEPTH or self.used > MAX_REF_COUNT:
            raise ImporterError("OpenAPI $ref resolution limits exceeded")
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                if not ref.startswith("#/"):
                    self.warnings.append(f"external $ref {ref!r} skipped")
                    return {}
                self.used += 1
                target = self.root
                for part in ref[2:].split("/"):
                    part = part.replace("~1", "/").replace("~0", "~")
                    if not isinstance(target, dict) or part not in target:
                        raise ImporterError(f"unresolvable local $ref: {ref}")
                    target = target[part]
                merged = dict(target) if isinstance(target, dict) else target
                if isinstance(merged, dict):
                    for k, v in node.items():
                        if k != "$ref":
                            merged[k] = v
                    return self.resolve(merged, depth + 1)
                return merged
            return {k: self.resolve(v, depth) for k, v in node.items()}
        if isinstance(node, list):
            return [self.resolve(v, depth) for v in node]
        return node


def parse(content: bytes, meta: dict, app: dict, route_templates: list[str]) -> Parsed:
    out = Parsed()
    text = content.decode("utf-8", errors="replace")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        msg = str(getattr(exc, "problem", None) or type(exc).__name__)[:160]
        import re as _re
        msg = _re.sub(r"'[^']*'", "'…'", msg)  # drop attacker-controlled tag names
        raise ImporterError(f"invalid YAML/JSON: {msg}") from exc
    if not isinstance(doc, dict) or not str(doc.get("openapi", "")).startswith("3."):
        raise ImporterError("not an OpenAPI 3.x document")

    resolver = _RefResolver(doc, out.warnings)
    doc = resolver.resolve(doc)

    origins = []
    for server in doc.get("servers") or []:
        if isinstance(server, dict) and server.get("url"):
            o, _, _ = split_url(str(server["url"]))
            if o:
                origins.append(o)
                h = host_of(o)
                if h:
                    out.hosts.add(h)
    default_origin = origins[0] if origins else meta.get("app_origin", "")

    paths = doc.get("paths")
    if not isinstance(paths, dict):
        raise ImporterError("OpenAPI document has no paths object")

    n_ops = 0
    seen_keys = set()
    for raw_path, path_item in sorted(paths.items()):
        if not isinstance(path_item, dict):
            continue
        shared_params = path_item.get("parameters") or []
        for method in sorted(path_item.keys()):
            if method.lower() not in HTTP_METHODS:
                continue
            op = path_item[method]
            if not isinstance(op, dict):
                continue
            n_ops += 1
            if n_ops > MAX_OPENAPI_OPS:
                raise ImporterError(f"more than {MAX_OPENAPI_OPS} operations")
            op = strip_sensitive_schema(dict(op))
            params = []
            for p in (shared_params + (op.get("parameters") or [])):
                if isinstance(p, dict) and p.get("name"):
                    params.append({"name": str(p["name"])[:80],
                                   "in": str(p.get("in", ""))[:20],
                                   "required": bool(p.get("required", False))})
            responses = op.get("responses") or {}
            codes = sorted(str(c) for c in responses.keys())[:20]
            payload = {
                "method": method.upper(),
                "path_template": raw_path,
                "origin": default_origin,
                "operation_id": str(op.get("operationId", ""))[:120],
                "summary": str(op.get("summary", ""))[:300],
                "description": str(op.get("description", ""))[:500],
                "parameters": params,
                "response_codes": codes,
                "tags": [str(t)[:60] for t in (op.get("tags") or [])][:10],
            }
            key = f"{payload['method']}|{default_origin}|{raw_path}"
            if key in seen_keys:
                out.warnings.append(f"duplicate operation {key}; later one ignored")
                continue
            seen_keys.add(key)
            out.evidence.append(("openapi_op", key, payload))

    title = ""
    info = doc.get("info") or {}
    if isinstance(info, dict):
        title = str(info.get("title", ""))[:120]
    out.evidence.append(("api_doc", f"{title or 'openapi'}|{len(seen_keys)}",
                         {"title": title, "version": str(info.get("version", ""))[:40],
                          "origin": default_origin, "operations": len(seen_keys)}))
    out.counts = {"operations": len(seen_keys), "paths": len(paths),
                  "external_refs_skipped": resolver.used and
                    sum(1 for w in out.warnings if "external $ref" in w) or 0}
    out.warnings.append("all example/default values stripped from schemas")
    return out
