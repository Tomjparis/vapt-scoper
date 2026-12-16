"""Evidence import pipeline: preview -> analyst confirms in-scope hosts ->
persist sanitized derived evidence. Parsing treats all input as untrusted."""

from __future__ import annotations

import hashlib
import json

from ..config import MAX_IMPORT_BYTES
from ..db import Database, new_id, row_to_dict, utcnow
from ..sanitize import host_of, is_first_party, normalize_path
from . import dom, har, notes, openapi
from . import recon as recon_importer

_KINDS = ("har", "dom", "openapi", "notes", "recon")


from .errors import ImporterError  # noqa: F401  (re-exported)


def detect_kind(filename: str, content: bytes) -> str:
    name = (filename or "").lower()
    if name.endswith(".har") or name.endswith(".json.har"):
        return "har"
    if name.endswith((".html", ".htm")):
        return "dom"
    if name.endswith((".yaml", ".yml")):
        return "openapi" if b"openapi" in content[:4096] else "notes"
    if name.endswith(".json"):
        head = content[:4096]
        return "openapi" if b'"openapi"' in head or b'"swagger"' in head else "har"
    # fall back to sniffing
    head = content[:4096].lstrip()
    if head.startswith(b"{"):
        return "openapi" if b'"openapi"' in head else "har"
    return "notes"


def _parser(kind: str):
    return {"har": har, "dom": dom, "openapi": openapi, "notes": notes,
            "recon": recon_importer}[kind]


def app_route_templates(db: Database, app_id: str) -> list[str]:
    rows = db.query(
        "SELECT item_key FROM evidence WHERE app_id=? AND category='route_template'",
        (app_id,))
    return [r["item_key"] for r in rows]


def get_app(db: Database, app_id: str) -> dict:
    row = db.one("SELECT * FROM apps WHERE id=?", (app_id,))
    if not row:
        raise ImporterError(f"unknown app id: {app_id}")
    return row_to_dict(row)


def _parse(db, app, kind, content, meta):
    route_templates = app_route_templates(db, app["id"])
    parsed = _parser(kind).parse(content, meta, app, route_templates)
    return parsed


def preview(db: Database, app_id: str, filename: str, content: bytes,
            meta: dict) -> dict:
    """Parse without persisting. Returns counts, warnings and the host list
    so the analyst can mark additional first-party hosts."""
    if len(content) > MAX_IMPORT_BYTES:
        raise ImporterError(f"file exceeds {MAX_IMPORT_BYTES}-byte limit")
    app = get_app(db, app_id)
    kind = meta.get("kind") or detect_kind(filename, content)
    if kind not in _KINDS:
        raise ImporterError(f"unsupported evidence kind: {kind}")
    parsed = _parse(db, app, kind, content, meta)
    first_party, third_party = classify_hosts(parsed.hosts, app["host"], [])
    return {
        "kind": kind,
        "filename": filename,
        "counts": parsed.counts,
        "warnings": parsed.warnings,
        "hosts": sorted(parsed.hosts),
        "suggested_first_party": sorted(first_party),
        "third_party_hosts": sorted(third_party),
        "evidence_items": len(parsed.evidence),
        "sha256": hashlib.sha256(content).hexdigest(),
        "meta": {k: v for k, v in meta.items() if k != "kind"} | {"kind": kind},
    }


def classify_hosts(hosts, app_host: str, extra_first_party: list[str]):
    first, third = set(), set()
    for h in hosts:
        (first if is_first_party(h, app_host, extra_first_party) else third).add(h)
    return first, third


def confirm(db: Database, app_id: str, filename: str, content: bytes,
            meta: dict, first_party_hosts: list[str]) -> dict:
    """Persist capture + sanitized evidence. Idempotent per (app, sha256).
    A failed confirm never disturbs prior valid state."""
    if len(content) > MAX_IMPORT_BYTES:
        raise ImporterError(f"file exceeds {MAX_IMPORT_BYTES}-byte limit")
    app = get_app(db, app_id)
    kind = meta.get("kind") or detect_kind(filename, content)
    sha = hashlib.sha256(content).hexdigest()

    existing = db.one("SELECT * FROM captures WHERE app_id=? AND sha256=?",
                      (app_id, sha))
    if existing:
        row = row_to_dict(existing)
        return {"status": "duplicate", "capture_id": row["id"],
                "kind": row["kind"], "message": "file already processed; no changes made"}

    parsed = None
    error = ""
    try:
        parsed = _parse(db, app, kind, content, meta)
    except Exception as exc:  # record failure, keep prior state intact
        error = f"{type(exc).__name__}: {exc}"

    capture_id = new_id()
    with db.transaction() as conn:
        if parsed is None:
            conn.execute(
                "INSERT INTO captures (id, app_id, kind, journey, role, captured_at,"
                " source_label, sha256, status, error, created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (capture_id, app_id, kind, meta.get("journey", ""),
                 meta.get("role", ""), meta.get("captured_at", ""),
                 meta.get("source_label", filename or kind), sha, "failed", error,
                 utcnow()))
            return {"status": "failed", "capture_id": capture_id, "error": error}

        first, third = classify_hosts(parsed.hosts, app["host"], first_party_hosts)
        conn.execute(
            "INSERT INTO captures (id, app_id, kind, journey, role, captured_at,"
            " source_label, sha256, status, warnings, summary,"
            " first_party_hosts, third_party_hosts, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (capture_id, app_id, kind, meta.get("journey", ""),
             meta.get("role", ""), meta.get("captured_at", ""),
             meta.get("source_label", filename or kind), sha, "imported",
             json.dumps(parsed.warnings), json.dumps(parsed.counts),
             json.dumps(sorted(first)), json.dumps(sorted(third)), utcnow()))
        for category, item_key, payload in parsed.evidence:
            conn.execute(
                "INSERT OR IGNORE INTO evidence"
                " (app_id, capture_id, category, item_key, payload) VALUES (?,?,?,?,?)",
                (app_id, capture_id, category, item_key, json.dumps(payload)))
        for item_type, item_ref, reason in parsed.flags:
            conn.execute(
                "INSERT INTO review_flags (app_id, item_type, item_ref, reason, created_at)"
                " VALUES (?,?,?,?,?)",
                (app_id, item_type, item_ref, reason, utcnow()))
    return {"status": "imported", "capture_id": capture_id, "kind": kind,
            "counts": parsed.counts, "warnings": parsed.warnings,
            "third_party_hosts": sorted(third)}
