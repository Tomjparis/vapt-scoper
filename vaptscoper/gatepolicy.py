"""Gateway policy and audit log: pure Python, no proxy dependency, fully testable.

Every request the tool sends passes `Policy.decide`. Each decision is written to
an append-only JSONL audit log whose lines are hash-chained, so editing or
deleting a line afterwards is detectable (`verify`).
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

POLICIES = ("passive", "block", "allow")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


def host_matches(host: str, allowed: str) -> bool:
    host = host.lower().rsplit(":", 1)[0] if host.count(":") == 1 else host.lower()
    allowed = allowed.lower().lstrip("*.").rstrip(".")
    allowed = allowed.rsplit(":", 1)[0] if allowed.count(":") == 1 else allowed   # ports are not scope
    host, allowed = host.rstrip("."), allowed.rstrip(".")
    return host == allowed or host.endswith("." + allowed)


@dataclass
class Policy:
    allow_hosts: list[str]                  # in scope: the app and anything the owner added
    out_of_scope: str = "passive"           # passive: GET/HEAD only | block | allow
    rate: float = 5.0                       # requests per second, per host
    max_requests: int = 50000               # whole-run budget
    stop_file: str = ""                     # create this file to halt everything at once
    sent: int = field(default=0, init=False)

    def in_scope(self, host: str) -> bool:
        return any(host_matches(host, a) for a in self.allow_hosts)

    def decide(self, method: str, host: str) -> tuple[bool, str]:
        """(allowed, reason)."""
        if self.stop_file and os.path.exists(self.stop_file):
            return False, "kill switch (stop file present)"
        if self.sent >= self.max_requests:
            return False, f"request budget of {self.max_requests} used up"
        if self.in_scope(host):
            self.sent += 1
            return True, "in scope"
        if self.out_of_scope == "allow":
            self.sent += 1
            return True, "out of scope, policy allow"
        if self.out_of_scope == "passive" and method.upper() in SAFE_METHODS:
            self.sent += 1
            return True, "out of scope, read-only request"
        return False, ("out of scope host" if self.out_of_scope == "block"
                       else f"out of scope host, {method.upper()} not allowed")


def query_names(url: str) -> list[str]:
    """Only parameter names are logged, never values."""
    return sorted({k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)})[:20]


class Audit:
    """Append-only, hash-chained JSONL."""

    def __init__(self, path: str):
        self.path = path
        self.prev = "0" * 64
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self._f = open(path, "a", encoding="utf-8")
        os.chmod(path, 0o600)

    def write(self, **record) -> None:
        record["t"] = round(time.time(), 3)
        record["prev"] = self.prev
        body = json.dumps(record, sort_keys=True, ensure_ascii=False)
        self.prev = hashlib.sha256(body.encode()).hexdigest()
        self._f.write(body + "\n")
        self._f.flush()

    def close(self) -> None:
        self._f.close()


def read(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def verify(path: str) -> tuple[bool, int, str]:
    """(intact, lines, problem). Detects edited, removed or reordered lines."""
    prev, n = "0" * 64, 0
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate((l.rstrip("\n") for l in f if l.strip()), 1):
            try:
                rec = json.loads(line)
            except ValueError:
                return False, n, f"line {n} is not valid JSON"
            if rec.get("prev") != prev:
                return False, n, f"chain broken at line {n}"
            prev = hashlib.sha256(line.encode()).hexdigest()
    return True, n, ""


def summarize(path: str) -> dict:
    recs = [r for r in read(path) if r.get("event") == "request"]
    allowed = [r for r in recs if r["decision"] == "allow"]
    blocked = [r for r in recs if r["decision"] == "block"]
    by_host: dict[str, dict] = {}
    for r in recs:
        h = by_host.setdefault(r["host"], {"allowed": 0, "blocked": 0, "scope": r.get("scope", "")})
        h["allowed" if r["decision"] == "allow" else "blocked"] += 1
    blocked_hosts: dict[str, int] = {}
    reasons: dict[str, int] = {}
    for r in blocked:
        blocked_hosts[r["host"]] = blocked_hosts.get(r["host"], 0) + 1
        reasons[r["reason"]] = reasons.get(r["reason"], 0) + 1
    ok, lines, problem = verify(path)
    return {"requests": len(recs), "allowed": len(allowed), "blocked": len(blocked),
            "hosts": by_host, "blocked_hosts": dict(sorted(blocked_hosts.items(),
                                                           key=lambda kv: -kv[1])),
            "reasons": reasons, "chain_intact": ok, "chain_problem": problem,
            "log": path}
