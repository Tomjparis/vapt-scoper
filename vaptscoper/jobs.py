"""Status files for long-running work (crawls, AI reports).

Jobs run as separate processes, so they survive a web-server restart; the
web UI only reads these small JSON files."""

from __future__ import annotations

import json
import os
import time

JOB_DIR = os.path.join("data", "jobs")


def _path(kind: str, app_id: str) -> str:
    return os.path.join(JOB_DIR, f"{kind}-{app_id}.json")


def write(kind: str, app_id: str, **fields) -> None:
    os.makedirs(JOB_DIR, exist_ok=True)
    current = read(kind, app_id, check_alive=False) or {}
    current.update(pid=os.getpid())
    current.update(fields, updated=time.time())     # an explicit pid wins
    tmp = _path(kind, app_id) + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(current, fh)
    os.replace(tmp, _path(kind, app_id))


def read(kind: str, app_id: str, check_alive: bool = True) -> dict | None:
    try:
        with open(_path(kind, app_id)) as fh:
            job = json.load(fh)
    except (OSError, ValueError):
        return None
    if check_alive and job.get("state") == "running" and not alive(job.get("pid")):
        starting = not job.get("pid") and time.time() - job.get("updated", 0) < 30
        if not starting:
            job["state"], job["error"] = "error", "the job stopped unexpectedly (process is gone)"
    return job


def alive(pid) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True
