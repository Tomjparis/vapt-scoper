"""Application-owner notes importer.

Documented, validated YAML/JSON format for roles, workflow steps, backend
components, integrations, data classifications and trust boundaries. Unknown
keys produce warnings; type violations fail the import. Content is analyst
documentation, but strings are still length-capped before storage."""

from __future__ import annotations

from dataclasses import dataclass, field

import yaml

from .errors import ImporterError

KNOWN_KEYS = {
    "app", "description", "roles", "workflows", "backend", "integrations",
    "trust_boundaries", "data_classifications", "sensitive_operations",
    "scope_note", "route_templates", "business_rules",
}

_COMPONENT_KINDS = ("service", "datastore", "queue", "integration")


@dataclass
class Parsed:
    evidence: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    hosts: set = field(default_factory=set)
    flags: list = field(default_factory=list)


def _s(value, limit=300) -> str:
    return str(value if value is not None else "")[:limit]


def _need(cond, message):
    if not cond:
        raise ImporterError(f"owner notes: {message}")


def parse(content: bytes, meta: dict, app: dict, route_templates: list[str]) -> Parsed:
    out = Parsed()
    text = content.decode("utf-8", errors="replace")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        # never echo attacker-controlled payload text into stored error messages
        msg = str(getattr(exc, "problem", None) or type(exc).__name__)[:160]
        import re as _re
        msg = _re.sub(r"'[^']*'", "'…'", msg)  # drop attacker-controlled tag names
        raise ImporterError(f"invalid YAML/JSON: {msg}") from exc
    _need(isinstance(doc, dict), "top level must be a mapping")
    for key in doc:
        if key not in KNOWN_KEYS:
            out.warnings.append(f"unknown top-level key {key!r} ignored")

    roles = doc.get("roles") or []
    _need(isinstance(roles, list), "'roles' must be a list")
    for r in roles:
        _need(isinstance(r, (str, dict)), "roles must be strings or mappings")
        label = r if isinstance(r, str) else r.get("role") or r.get("name")
        _need(label, "role entry needs a 'role' or 'name'")
        desc = "" if isinstance(r, str) else _s(r.get("description", ""))
        out.evidence.append(("role", f"documented|{_s(label, 80)}",
                             {"role": _s(label, 80), "description": desc,
                              "source": "owner notes"}))

    workflows = doc.get("workflows") or []
    _need(isinstance(workflows, list), "'workflows' must be a list")
    for i, wf in enumerate(workflows):
        _need(isinstance(wf, dict), f"workflow {i} must be a mapping")
        name = _s(wf.get("name", ""), 120)
        _need(name, f"workflow {i} needs a 'name'")
        steps = wf.get("steps") or []
        _need(isinstance(steps, list), f"workflow {name!r}: steps must be a list")
        norm_steps = []
        for j, step in enumerate(steps):
            _need(isinstance(step, dict), f"workflow {name!r} step {j} must be a mapping")
            ep = step.get("endpoint") or {}
            _need(isinstance(ep, dict), f"workflow {name!r} step {j}: endpoint must be a mapping")
            norm_steps.append({
                "order": j + 1,
                "description": _s(step.get("description", "")),
                "screen": _s(step.get("screen", "")),
                "endpoint_method": _s(ep.get("method", ""), 10).upper(),
                "endpoint_path": _s(ep.get("path", "")),
                "data_exchange": _s(step.get("data_exchange", "")),
            })
        components = wf.get("components") or []
        _need(isinstance(components, list) and all(isinstance(x, str) for x in components),
              f"workflow {name!r}: components must be a list of component names")
        payload = {
            "name": name,
            "actor": _s(wf.get("actor", ""), 80),
            "entry": _s(wf.get("entry", "")),
            "business_goal": _s(wf.get("business_goal", "")),
            "components": [_s(x, 120) for x in components],
            "steps": norm_steps,
            "business_rules": [_s(r) for r in (wf.get("business_rules") or [])][:20],
            "data_exchanges": [_s(r) for r in (wf.get("data_exchanges") or [])][:20],
            "source": "owner notes",
        }
        out.evidence.append(("workflow", f"documented|{name}", payload))

    backend = doc.get("backend") or {}
    _need(isinstance(backend, dict), "'backend' must be a mapping")
    for kind in _COMPONENT_KINDS:
        items = backend.get(kind + "s") or backend.get(kind) or []
        _need(isinstance(items, list), f"backend {kind}s must be a list")
        for c in items:
            _need(isinstance(c, dict), f"backend {kind}: entries must be mappings")
            cname = _s(c.get("name", ""), 120)
            _need(cname, f"backend {kind} entry needs a 'name'")
            payload = {"kind": kind, "name": cname,
                       "host": _s(c.get("host", ""), 120),
                       "description": _s(c.get("description", "")),
                       "classification": _s(c.get("classification", ""), 80),
                       "source": "owner notes"}
            if payload["host"]:
                out.hosts.add(payload["host"].lower())
            out.evidence.append(("component", f"{kind}|{cname}", payload))

    for tb in (doc.get("trust_boundaries") or []):
        _need(isinstance(tb, dict), "trust_boundaries entries must be mappings")
        name = _s(tb.get("name", ""), 120)
        _need(name, "trust boundary needs a 'name'")
        out.evidence.append(("trust_boundary", f"documented|{name}", {
            "name": name, "from": _s(tb.get("from", ""), 120),
            "to": _s(tb.get("to", ""), 120),
            "description": _s(tb.get("description", "")),
            "classification": _s(tb.get("classification", ""), 80),
            "source": "owner notes"}))

    for dc in (doc.get("data_classifications") or []):
        _need(isinstance(dc, dict), "data_classifications entries must be mappings")
        subject = _s(dc.get("subject", ""), 120)
        _need(subject, "data classification needs a 'subject'")
        out.evidence.append(("classification", f"documented|{subject}", {
            "subject": subject, "classification": _s(dc.get("classification", ""), 80),
            "source": "owner notes"}))

    for tmpl in (doc.get("route_templates") or []):
        _need(isinstance(tmpl, str) and tmpl.startswith("/"),
              "route_templates must be path strings starting with '/'")
        out.evidence.append(("route_template", tmpl.strip(), {"template": tmpl.strip()}))

    app_note = {
        "description": _s(doc.get("description", ""), 600),
        "scope_note": _s(doc.get("scope_note", ""), 600),
        "sensitive_operations": [_s(s, 200) for s in (doc.get("sensitive_operations") or [])][:20],
        "business_rules": [_s(r) for r in (doc.get("business_rules") or [])][:20],
        "source": "owner notes",
    }
    out.evidence.append(("app_note", "documented|app", app_note))

    out.counts = {
        "roles": len(roles), "workflows": len(workflows),
        "components": sum(1 for c, _, _ in out.evidence if c == "component"),
        "trust_boundaries": len(doc.get("trust_boundaries") or []),
        "route_templates": len(doc.get("route_templates") or []),
    }
    return out
