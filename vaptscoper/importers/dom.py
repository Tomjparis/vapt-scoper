"""Saved HTML / DOM snapshot importer.

Parsing is inert: Python's stdlib html.parser never executes markup and this
module stores only structure — tags, attribute names for forms/fields, asset
URLs and the document title. Form values, textarea contents, inline scripts
and arbitrary page text are excluded from storage."""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser

from ..config import MAX_DOM_NODES
from ..sanitize import host_of, normalize_path, split_url
from .errors import ImporterError

_TECH_PATTERNS = [
    ("react", "React"), ("vue", "Vue.js"), ("angular", "Angular"),
    ("jquery", "jQuery"), ("next", "Next.js"), ("nuxt", "Nuxt"),
    ("webpack", "Webpack"), ("vite", "Vite"), ("tailwind", "Tailwind CSS"),
    ("bootstrap", "Bootstrap"), ("ember", "Ember"), ("svelte", "Svelte"),
    ("alpine", "Alpine.js"), ("htmx", "htmx"),
]


@dataclass
class Parsed:
    evidence: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    hosts: set = field(default_factory=set)
    flags: list = field(default_factory=list)


class _Collector(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.nodes = 0
        self.title_parts: list[str] = []
        self._in_title = False
        self.links: set[str] = set()
        self.forms: list[dict] = []
        self._form_stack: list[dict] = []
        self.assets: list[dict] = []
        self.tech: dict[str, dict] = {}
        self.inline_scripts = 0
        self.dropped_values = 0

    def handle_starttag(self, tag, attrs):
        self.nodes += 1
        if self.nodes > MAX_DOM_NODES:
            raise ImporterError(f"DOM exceeds {MAX_DOM_NODES} nodes")
        attrs = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag == "a" and attrs.get("href"):
            self._maybe_link(attrs["href"])
        elif tag == "form":
            form = {"action": attrs.get("action", ""), "method": attrs.get("method", "GET").upper(),
                    "fields": []}
            self.forms.append(form)
            self._form_stack.append(form)
        elif tag in ("input", "select", "textarea", "button") and self._form_stack:
            field = {"name": attrs.get("name", ""), "type": attrs.get("type", tag),
                     "id": attrs.get("id", "")}
            self._form_stack[-1]["fields"].append(field)
            if attrs.get("value") is not None or tag == "textarea":
                self.dropped_values += 1
        elif tag == "script":
            src = attrs.get("src")
            if src:
                self._asset(src, "script")
                self._tech_from(src)
            else:
                self.inline_scripts += 1
        elif tag == "link" and attrs.get("rel", "").lower() == "stylesheet":
            self._asset(attrs.get("href", ""), "stylesheet")
        elif tag == "img" and attrs.get("src"):
            self._asset(attrs["src"], "image")
        elif tag == "meta":
            gen = attrs.get("content", "") if attrs.get("name", "").lower() == "generator" else ""
            if gen:
                self.tech.setdefault("meta-generator", {"indicator": gen.strip()[:80],
                                                        "evidence": "<meta name=generator>"})

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "form" and self._form_stack:
            self._form_stack.pop()

    def handle_data(self, data):
        if self._in_title:
            self.title_parts.append(data)

    @property
    def title(self) -> str:
        return " ".join("".join(self.title_parts).split())[:200]

    def _maybe_link(self, href: str):
        if href.startswith(("javascript:", "data:", "mailto:", "tel:", "#")):
            return
        self.links.add(href)

    def _asset(self, url: str, kind: str):
        if url.startswith(("data:", "javascript:")):
            return
        self.assets.append({"url": url, "kind": kind})

    def _tech_from(self, src: str):
        low = src.lower()
        for pat, name in _TECH_PATTERNS:
            if pat in low and name not in self.tech:
                self.tech[name] = {"indicator": name, "evidence": src[:160]}


def parse(content: bytes, meta: dict, app: dict, route_templates: list[str]) -> Parsed:
    out = Parsed()
    screen_url = meta.get("screen_url", "")
    if not screen_url:
        raise ImporterError("DOM snapshots require a screen_url label")
    origin, raw_path, _ = split_url(screen_url)
    host = host_of(screen_url)
    if host:
        out.hosts.add(host)

    try:
        text = content.decode("utf-8", errors="replace")
    except Exception as exc:
        raise ImporterError(f"cannot decode HTML: {exc}") from exc

    collector = _Collector()
    try:
        collector.feed(text)
        collector.close()
    except ImporterError:
        raise
    except Exception as exc:
        raise ImporterError(f"HTML parse error: {exc}") from exc

    norm_path, ambiguous = normalize_path(raw_path, route_templates)
    for _, raw_seg in ambiguous:
        reason = (f"screen URL segment {raw_seg!r} looks like an identifier but"
                  " matches no conservative pattern; needs review")
        out.flags.append(("ambiguous_path", f"{host}{norm_path}", reason))
        out.warnings.append(reason)

    norm_forms = []
    for form in collector.forms:
        action = form["action"] or norm_path
        a_origin, a_path, _ = split_url(action) if action.startswith(("http://", "https://")) \
            else (origin, action, [])
        a_norm, a_amb = normalize_path(a_path or "/", route_templates)
        for _, raw_seg in a_amb:
            out.flags.append(("ambiguous_path", f"{method_or_get(form)}{host}{a_norm}",
                              f"form action segment {raw_seg!r} needs review"))
        norm_forms.append({"action": a_norm, "action_origin": a_origin or origin,
                           "method": form["method"],
                           "fields": [f for f in form["fields"] if f["name"] or f["id"]]})

    screen_payload = {
        "route": norm_path, "origin": origin, "name": collector.title,
        "links": sorted(collector.links), "forms": norm_forms,
    }
    out.evidence.append(("screen", f"{origin}|{norm_path}", screen_payload))

    seen = set()
    for a in collector.assets:
        try:
            a_origin, a_path, _ = split_url(a["url"]) if a["url"].startswith(("http://", "https://")) \
                else (origin, a["url"], [])
        except Exception:
            continue
        if not a_path:
            continue
        a_norm, _ = normalize_path(a_path, route_templates)
        key = f"{a['kind']}|{a_origin}|{a_norm}"
        if key in seen:
            continue
        seen.add(key)
        out.hosts.add(host_of(a_origin) or host)
        out.evidence.append(("asset", f"{a_origin}|{a_norm}",
                             {"origin": a_origin, "path": a_norm, "kind": a["kind"],
                              "raw_ref": a["url"][:160]}))

    for name, t in sorted(collector.tech.items()):
        out.evidence.append(("tech", f"{name}|{t['evidence'][:60]}", t))

    out.counts = {
        "forms": len(norm_forms),
        "links": len(screen_payload["links"]),
        "assets": len(seen),
        "fields": sum(len(f["fields"]) for f in norm_forms),
        "inline_scripts_excluded": collector.inline_scripts,
        "field_values_excluded": collector.dropped_values,
    }
    if collector.inline_scripts:
        out.warnings.append(
            f"{collector.inline_scripts} inline script block(s) excluded from storage")
    if collector.dropped_values:
        out.warnings.append(
            f"{collector.dropped_values} form field value(s) excluded from storage")
    return out


def method_or_get(form: dict) -> str:
    return str(form.get("method", "GET")).upper() + " "
