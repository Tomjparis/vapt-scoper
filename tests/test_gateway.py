import http.server
import shutil
import threading
from pathlib import Path

import pytest

from vaptscoper import gatepolicy
from vaptscoper.gatepolicy import Audit, Policy


def test_scope_matches_subdomains_not_lookalikes():
    p = Policy(allow_hosts=["pw.live"])
    assert p.in_scope("pw.live") and p.in_scope("api.pw.live")
    assert not p.in_scope("evilpw.live") and not p.in_scope("pw.live.evil.com")


def test_passive_policy_allows_reads_blocks_writes_out_of_scope():
    p = Policy(allow_hosts=["a.test"])
    assert p.decide("POST", "a.test")[0]
    assert p.decide("GET", "cdn.other")[0]
    assert not p.decide("POST", "cdn.other")[0]
    assert not Policy(allow_hosts=["a.test"], out_of_scope="block").decide("GET", "x.y")[0]
    assert Policy(allow_hosts=["a.test"], out_of_scope="allow").decide("DELETE", "x.y")[0]


def test_budget_and_kill_switch(tmp_path):
    p = Policy(allow_hosts=["a.test"], max_requests=2, stop_file=str(tmp_path / "STOP"))
    assert p.decide("GET", "a.test")[0] and p.decide("GET", "a.test")[0]
    assert "budget" in p.decide("GET", "a.test")[1]
    q = Policy(allow_hosts=["a.test"], stop_file=str(tmp_path / "STOP"))
    (tmp_path / "STOP").touch()
    assert "kill switch" in q.decide("GET", "a.test")[1]


def test_audit_chain_detects_edit_and_deletion(tmp_path):
    path = str(tmp_path / "a.jsonl")
    a = Audit(path)
    for i in range(4):
        a.write(event="request", decision="allow", host="h", n=i)
    a.close()
    assert gatepolicy.verify(path)[0]
    lines = Path(path).read_text().splitlines()
    Path(path).write_text("\n".join(lines[:1] + lines[2:]) + "\n")        # drop one
    assert not gatepolicy.verify(path)[0]
    Path(path).write_text("\n".join(lines).replace('"n": 1', '"n": 9') + "\n")  # edit one
    assert not gatepolicy.verify(path)[0]


def test_query_values_never_logged():
    assert gatepolicy.query_names("https://a/x?token=SECRET&b=1&token=2") == ["b", "token"]


@pytest.mark.skipif(not (Path(__import__("sys").executable).parent / "mitmdump").exists(),
                    reason="mitmproxy not installed")
def test_gateway_blocks_and_logs_through_a_real_proxy(tmp_path):
    import urllib.error
    import urllib.request
    from vaptscoper.gateway import Gateway

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
        do_POST = do_GET

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with Gateway("t", "localhost", tmp_path, rate=0) as gw:
            op = gw.opener()

            def status(url, data=None):
                try:
                    return op.open(urllib.request.Request(url, data=data), timeout=10).status
                except urllib.error.HTTPError as e:
                    return e.code
            assert status(f"http://localhost:{port}/a?k=SECRET", b"x") == 200      # in scope
            assert status(f"http://127.0.0.1:{port}/b") == 200                     # out, read-only
            assert status(f"http://127.0.0.1:{port}/c", b"x") == 403               # out, write
        s = gatepolicy.summarize(gw.audit_path)
        assert (s["allowed"], s["blocked"], s["chain_intact"]) == (2, 1, True)
        assert "SECRET" not in Path(gw.audit_path).read_text()
    finally:
        srv.shutdown()


def test_ports_are_not_part_of_scope():
    assert Policy(allow_hosts=["localhost:8765"]).in_scope("localhost")
    assert Policy(allow_hosts=["pw.live"]).in_scope("pw.live:443")
