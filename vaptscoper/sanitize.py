"""Ingest-time sanitization.

Rules enforced here (before anything is persisted):
- URLs are reduced to scheme, host and path. Fragments are dropped, query
  parameter *values* are dropped (names are retained for analysis).
- Path identifiers are normalized only when they match a recognized,
  conservative identifier shape or a configured route template. Anything
  merely id-*looking* is flagged ambiguous and its segment is replaced with
  a review placeholder rather than silently treated as an identifier.
- OpenAPI schemas are walked and example/default values removed.
- Export text is escaped against spreadsheet formula injection.
"""

from __future__ import annotations

import re
from urllib.parse import quote, urlsplit, urlunsplit

from .config import UUID_RE

_IDENT_PATTERNS = [
    re.compile(r"^\d+$"),                                   # numeric id
    re.compile(UUID_RE + "$", re.IGNORECASE),               # UUID
    re.compile(r"^[0-9a-f]{24}$", re.IGNORECASE),           # Mongo ObjectId
    re.compile(r"^[0-9a-f]{32}$", re.IGNORECASE),           # md5-ish
    re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE),           # sha1-ish
    re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE),           # sha256-ish
    re.compile(r"^[A-Za-z0-9]{20,}$"),                      # long opaque token
    re.compile(r"^(?=.*[A-Za-z])[A-Za-z0-9_-]+-\d{5,}(\.\w{1,5})?$"),   # name-slug ending in a long number
]

# Conservative: 4-19 chars, at least one uppercase letter and one digit.
# (plain words like "css2" or "utf8" stay untouched; uuid/hex/numeric shapes
# are already handled by the identifier patterns above.)
_AMBIGUOUS = re.compile(r"^(?=.*[A-Z])(?=.*\d)[A-Za-z0-9_-]{4,19}$")

_SAFE_ID_RE = re.compile(r"[^a-z0-9]+")


def normalize_segment(seg: str, route_templates: list[str] | None, depth: int = 0):
    """Return (normalized_segment, ambiguous: bool)."""
    seg = quote(seg, safe=":@~!$&'()*+,;=-._")
    for tmpl in route_templates or []:
        parts = [p for p in tmpl.strip("/").split("/") if p != ""]
        # caller handles whole-path matching; per-segment fallback:
        if seg in parts and seg.startswith("{"):
            return seg, False
    if any(p.match(seg) for p in _IDENT_PATTERNS):
        return "{id}", False
    if _AMBIGUOUS.match(seg):
        return "{id?}", True
    return seg, False


def normalize_path(path: str, route_templates: list[str] | None = None):
    """Normalize a concrete path. Returns (normalized_path, ambiguous_segments)."""
    path = path.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    # Route templates are applied as whole-path shapes first.
    segs = [s for s in path.split("/") if s != ""]
    for tmpl in route_templates or []:
        tparts = [p for p in tmpl.strip("/").split("/") if p != ""]
        if len(tparts) != len(segs):
            continue
        match, out = True, []
        for t, s in zip(tparts, segs):
            if t.startswith("{") and t.endswith("}"):
                out.append(t)          # keep the template's parameter name
            elif t == s:
                out.append(s)
            else:
                match = False
                break
        if match:
            return "/" + "/".join(out), []
    out, ambiguous = [], []
    for i, s in enumerate(segs):
        if s.startswith("{") and s.endswith("}"):
            out.append(s)               # already normalized: keep it stable
            continue
        n, amb = normalize_segment(s, route_templates)
        if amb:
            ambiguous.append((i, s))
        out.append(n)
    normalized = "/" + "/".join(out)
    if path.endswith("/") and len(out) > 0:
        normalized += "/"
    return normalized, ambiguous


def canonical_key(method: str, origin: str, path: str) -> str:
    """Dedupe/matching key: method + origin + path with every parameter
    segment (templated or recognized-id) collapsed to '*'."""
    segs = [s for s in path.split("/") if s != ""]
    canon = "/".join("*" if (s.startswith("{") or _IDENTish(s)) else s for s in segs)
    return f"{method.upper()} {origin} /{canon}"


def _IDENTish(seg: str) -> bool:
    return any(p.match(seg) for p in _IDENT_PATTERNS)


def split_url(url: str):
    """Reduce a URL to (origin, normalized-safe path, query_param_names).
    Fragment and query values are discarded. Never raises."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "", "/", []
    scheme = parts.scheme.lower() if parts.scheme else "https"
    host = parts.netloc.lower()
    origin = urlunsplit((scheme, host, "", "", ""))
    path = parts.path or "/"
    qnames = sorted(set(re.findall(r"([^=&]+)=", parts.query)))
    return origin, path, qnames


def host_of(url: str) -> str:
    try:
        return urlsplit(url).netloc.lower()
    except ValueError:
        return ""


def is_first_party(host: str, app_host: str, extra_first_party: list[str]) -> bool:
    host = host.lower()
    app_host = app_host.lower()
    if host in {h.lower() for h in extra_first_party}:
        return True
    return host == app_host or host.endswith("." + app_host)


def strip_sensitive_schema(obj):
    """Recursively remove example/default/examples values from an OpenAPI
    fragment (in place)."""
    if isinstance(obj, dict):
        for k in ("example", "examples", "default"):
            obj.pop(k, None)
        for v in obj.values():
            strip_sensitive_schema(v)
    elif isinstance(obj, list):
        for v in obj:
            strip_sensitive_schema(v)
    return obj


def csv_cell(value) -> str:
    """CSV cell with spreadsheet-formula injection neutralized."""
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@")):
        text = "'" + text
    return text


def md_inline(text) -> str:
    """Escape imported free text for use inside Markdown tables/prose."""
    text = "" if text is None else str(text)
    return (text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")).strip()


def safe_node_id(text: str, taken: set[str]) -> str:
    """Deterministic Mermaid-safe identifier."""
    base = _SAFE_ID_RE.sub("_", str(text).lower()).strip("_") or "node"
    cand, i = base, 2
    while cand in taken:
        cand = f"{base}_{i}"
        i += 1
    taken.add(cand)
    return cand


def mermaid_label(text: str) -> str:
    return str(text).replace('"', "'").replace("\n", " ")
