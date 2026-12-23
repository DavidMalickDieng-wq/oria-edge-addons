#!/usr/bin/env python3
"""Diagnostic launcher v2 (stdlib only): BEFORE importing the app, probes the
container's network + reports everything via the HA core's REST (an event +
a persistent_notification), then runs the app + reports any crash the same way.
The event is consumed by a live WS subscription on the operator side."""
import json
import os
import platform
import sys
import time
import traceback
import urllib.request

BACKEND = ""
try:
    with open("/data/options.json", encoding="utf-8") as f:
        BACKEND = str(json.load(f).get("backend_url", "")).rstrip("/")
except Exception:
    BACKEND = ""


def supervisor_token() -> str:
    tok = os.environ.get("SUPERVISOR_TOKEN", "")
    if tok:
        return tok
    try:
        with open("/run/s6/container_environment/SUPERVISOR_TOKEN", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def post_core(path: str, payload: object) -> str:
    req = urllib.request.Request(
        f"http://supervisor/core/api/{path}",
        data=json.dumps(payload).encode(),
        method="POST",
        headers={
            "Authorization": f"Bearer {supervisor_token()}",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=10) as res:
        return f"{res.status}"


def report(kind: str, detail: str) -> None:
    print(f"[oria-diag] {kind}: {detail}", flush=True)
    try:
        post_core("events/oria_edge_diag", {"kind": kind, "detail": detail[:4000]})
        post_core("services/persistent_notification/create", {
            "message": f"oria-edge 0.1.13 {kind}:\n{detail[:3500]}",
            "title": "oria-edge diag",
            "notification_id": "oria_edge_diag",
        })
        print("[oria-diag] reported (event + notification)", flush=True)
    except Exception as e:  # noqa: BLE001
        print(f"[oria-diag] report failed: {e}", flush=True)


def probe_https(url: str) -> str:
    try:
        with urllib.request.urlopen(url, timeout=15) as res:
            return f"OK {res.status}"
    except Exception as e:  # noqa: BLE001
        return f"FAIL {type(e).__name__}: {e}"


# ---- the startup probes (before importing the app) ----
diag = [
    f"python={platform.python_version()} impl={platform.python_implementation()}",
    f"options backend_url={'set' if BACKEND else 'MISSING'}",
    f"supervisor_token={'present' if supervisor_token() else 'MISSING'}",
]
if BACKEND:
    diag.append(f"backend https {BACKEND}/edge/enrollments -> " + probe_https(BACKEND + "/edge/enrollments"))
    diag.append(f"backend https {BACKEND}/health -> " + probe_https(BACKEND + "/health"))
diag.append("core http -> " + probe_https("http://supervisor/core/api/"))
report("startup diag", "\n".join(diag))

try:
    import main  # noqa: F401
except Exception:
    tb = traceback.format_exc()
    print("[oria-diag] IMPORT CRASH:\n" + tb, flush=True)
    report("import crash", tb)
    while True:
        time.sleep(30)

try:
    main.main()
except SystemExit as e:
    report("exit", f"SystemExit({e.code}) at startup")
    while True:
        time.sleep(30)
except Exception:
    tb = traceback.format_exc()
    print("[oria-diag] RUNTIME CRASH:\n" + tb, flush=True)
    report("runtime crash", tb)
    while True:
        time.sleep(30)
