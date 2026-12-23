#!/usr/bin/env python3
"""Minimal crash reporter (stdlib only): runs the app; on an unhandled startup
crash posts the TRACEBACK to the HA event bus + a persistent_notification
(NO secrets, NO tokens, NO option values - tracebacks only) then exits so the
supervisor shows the error state. 0.1.14."""
import json
import os
import sys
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


def report(tb: str) -> None:
    try:
        payload = json.dumps({
            "message": f"oria-edge crash:\n{tb[:3000]}",
            "title": "oria-edge crash",
            "notification_id": "oria_edge_crash",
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
    except Exception:  # noqa: BLE001 - best effort
        pass


try:
    import main  # noqa: F401
    main.main()
except SystemExit:
    raise
except Exception:
    tb = traceback.format_exc()
    print(tb, flush=True)
    report(tb)
    sys.exit(1)
