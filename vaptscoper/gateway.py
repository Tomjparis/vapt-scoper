"""Run the scoping gateway (a local mitmproxy) and route the tool's traffic through it."""
from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from . import gatepolicy


class GatewayError(Exception):
    pass


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Gateway:
    """Context manager: starts mitmdump with the policy add-on, stops it on exit."""

    def __init__(self, app_id: str, app_host: str, data_dir: str | Path, *,
                 allow_hosts=(), out_of_scope="passive", rate=5.0, max_requests=50000):
        if out_of_scope not in gatepolicy.POLICIES:
            raise GatewayError(f"out-of-scope policy must be one of {gatepolicy.POLICIES}")
        self.app_id, self.app_host = app_id, app_host
        self.dir = Path(data_dir) / "gateway"
        self.allow = sorted({h.lower().rsplit(":", 1)[0] for h in (app_host, *allow_hosts)})
        self.policy, self.rate, self.max_requests = out_of_scope, rate, max_requests
        stamp = time.strftime("%Y%m%d-%H%M%S")
        self.audit_path = str(self.dir / f"audit-{app_id}-{stamp}.jsonl")
        self.stop_file = str(self.dir / "STOP")
        self.port = 0
        self.proc: subprocess.Popen | None = None

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def ca_path(self) -> str:
        return str(self.dir / "ca" / "mitmproxy-ca-cert.pem")

    def __enter__(self) -> "Gateway":
        exe = Path(sys.executable).parent / "mitmdump"
        if not exe.exists():
            raise GatewayError("mitmproxy is not installed (pip install mitmproxy)")
        (self.dir / "ca").mkdir(parents=True, exist_ok=True)
        Path(self.stop_file).unlink(missing_ok=True)
        self.port = _free_port()
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parent.parent),
                   VAPT_GATEWAY=json.dumps({
            "app": self.app_id, "allow": self.allow, "out_of_scope": self.policy,
            "rate": self.rate, "max_requests": self.max_requests,
            "audit": self.audit_path, "stop_file": self.stop_file}))
        log = open(self.dir / "mitmdump.log", "ab")
        self.proc = subprocess.Popen(
            [str(exe), "--listen-host", "127.0.0.1", "--listen-port", str(self.port),
             "--set", f"confdir={self.dir / 'ca'}", "-q",
             "-s", str(Path(__file__).with_name("gateway_addon.py"))],
            env=env, stdout=log, stderr=log)
        for _ in range(150):
            if self.proc.poll() is not None:
                raise GatewayError("the gateway exited at startup (see data/gateway/mitmdump.log)")
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.5).close()
                if Path(self.ca_path).exists():
                    return self
            except OSError:
                pass
            time.sleep(0.2)
        self.__exit__()
        raise GatewayError("the gateway did not start in time")

    def __exit__(self, *exc) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def opener(self, *handlers) -> urllib.request.OpenerDirector:
        ctx = ssl.create_default_context(cafile=self.ca_path)
        return urllib.request.build_opener(
            *handlers, urllib.request.ProxyHandler({"http": self.proxy_url, "https": self.proxy_url}),
            urllib.request.HTTPSHandler(context=ctx))

    def summary(self) -> dict:
        return gatepolicy.summarize(self.audit_path)
