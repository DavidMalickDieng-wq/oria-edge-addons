#!/usr/bin/env python3
"""Diagnostic launcher (stdlib only): imports the real app + reports ANY
startup crash as a persistent_notification in HA (readable via the REST API)
then keeps the container alive so the supervisor stays 'started'."""
import json
import os
import sys
import time
import traceback
import urllib.request


def supervisor_token() -> str:
    tok = os.environ.get("SUPERVISOR_TOKEN", "")
    if tok:
        return tok
    try:
        with open("/run/s6/container_environment/SUPERVISOR_TOKEN", encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def report(kind: str, tb: str) -> None:
    try:
        payload = json.dumps({
            "message": f"oria-edge 0.1.12 {kind}:\n{tb[:3500]}",
            "title": "oria-edge diag",
            "notification_id": "oria_edge_diag",
        }).encode()
        req = urllib.request.Request(
            "http://supervisor/core/api/services/persistent_notification/create",
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {supervisor_token()}",
                "Content-Type": "application/json",
            },
        )
        urllib.request.urlopen(req, timeout=10)
        print("[oria-diag] crash reported to HA persistent_notification", flush=True)
    except Exception as e:  # noqa: BLE001 - the report is best-effort by design
        print(f"[oria-diag] report failed: {e}", flush=True)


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
    tb = f"SystemExit({e.code}) at startup"
    print("[oria-diag] EXIT:\n" + tb, flush=True)
    report("exit", tb)
    while True:
        time.sleep(30)
except Exception:
    tb = traceback.format_exc()
    print("[oria-diag] RUNTIME CRASH:\n" + tb, flush=True)
    report("runtime crash", tb)
    while True:
        time.sleep(30)
