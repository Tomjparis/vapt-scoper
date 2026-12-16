"""mitmproxy add-on: enforces vaptscoper.gatepolicy on every request.

Loaded by `mitmdump -s`; configuration arrives in the VAPT_GATEWAY environment
variable as JSON. Kept thin: the decisions live in gatepolicy.
"""
import asyncio
import json
import os
import time

from mitmproxy import http

from vaptscoper import gatepolicy

CFG = json.loads(os.environ["VAPT_GATEWAY"])


class Gateway:
    def __init__(self):
        self.policy = gatepolicy.Policy(
            allow_hosts=CFG["allow"], out_of_scope=CFG["out_of_scope"], rate=CFG["rate"],
            max_requests=CFG["max_requests"], stop_file=CFG["stop_file"])
        self.audit = gatepolicy.Audit(CFG["audit"])
        self.audit.write(event="start", app=CFG.get("app", ""), allow=CFG["allow"],
                         out_of_scope=CFG["out_of_scope"], rate=CFG["rate"],
                         max_requests=CFG["max_requests"])
        self.next_slot: dict[str, float] = {}

    async def request(self, flow: http.HTTPFlow) -> None:
        req = flow.request
        host = req.pretty_host.lower()
        allowed, reason = self.policy.decide(req.method, host)
        flow.metadata["vapt_reason"] = reason
        scope = "in" if self.policy.in_scope(host) else "out"
        if not allowed:
            self.audit.write(event="request", decision="block", reason=reason, method=req.method,
                             host=host, path=req.path.split("?")[0], query=gatepolicy.query_names(req.url),
                             scope=scope)
            flow.response = http.Response.make(
                403, f"Blocked by the vapt-scoper gateway: {reason}\n",
                {"Content-Type": "text/plain", "X-VAPT-Gateway": "blocked"})
            return
        if self.policy.rate > 0:                      # one slot per host every 1/rate seconds
            gap = 1.0 / self.policy.rate
            now = time.monotonic()
            slot = max(now, self.next_slot.get(host, 0.0))
            self.next_slot[host] = slot + gap
            if slot > now:
                await asyncio.sleep(slot - now)
        flow.metadata["vapt_scope"] = scope

    def response(self, flow: http.HTTPFlow) -> None:
        if flow.response is None or flow.response.headers.get("X-VAPT-Gateway") == "blocked":
            return
        req = flow.request
        self.audit.write(event="request", decision="allow", reason=flow.metadata.get("vapt_reason", ""),
                         method=req.method, host=req.pretty_host.lower(),
                         path=req.path.split("?")[0], query=gatepolicy.query_names(req.url),
                         scope=flow.metadata.get("vapt_scope", ""), status=flow.response.status_code,
                         bytes=len(flow.response.content or b""))

    def error(self, flow: http.HTTPFlow) -> None:
        req = flow.request
        self.audit.write(event="request", decision="allow", reason="failed upstream",
                         method=req.method, host=req.pretty_host.lower(), path=req.path.split("?")[0],
                         query=gatepolicy.query_names(req.url), scope=flow.metadata.get("vapt_scope", ""),
                         error=str(flow.error)[:120])

    def done(self) -> None:
        self.audit.write(event="end", sent=self.policy.sent)
        self.audit.close()


addons = [Gateway()]
