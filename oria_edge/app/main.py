#!/usr/bin/env python3
"""Oria Edge add-on — the HA box connector (docs/edge-plan.md).

- Enrolls itself: generates an RSA key LOCALLY (it never leaves the box),
  sends a CSR + the one-time enrollment code, stores the signed certificate.
- Watches the mapped HA entities (WebSocket state_changed) and publishes
  normalized events over MQTT TLS 8883 (outbound only).
- Store-and-forward: an on-disk queue with the seq counter; events keep their
  original timestamps and are retried until the broker acks (QoS 1); the
  backend dedupes by (device_id, seq).
- Heartbeat every 60 s (MQTT + HTTPS fallback), commands (announce / lamp /
  test), remote config poll with the command piggyback, candidate entity
  listing for the console pairing wizard.
- NO Home Assistant credentials ever leave the box. The only cloud-side secret
  is the device secret minted at enrollment (stored in /data).
"""
import json
import os
import random
import re
import threading
import time
import base64
import xml.etree.ElementTree as ET

import requests
import paho.mqtt.client as mqtt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

VERSION = os.environ.get("ADDON_VERSION", "0.1.24")  # keep in sync with config.yaml
DATA = "/data"
STATE_FILE = os.path.join(DATA, "enrolled.json")
KEY_FILE = os.path.join(DATA, "key.pem")
CERT_FILE = os.path.join(DATA, "cert.pem")
CA_FILE = os.path.join(DATA, "ca.pem")
QUEUE_FILE = os.path.join(DATA, "queue.jsonl")
SEQ_FILE = os.path.join(DATA, "seq")
HEARTBEAT_S = 60
CONFIG_POLL_S = 300


def log(msg: str) -> None:
    print(f"[oria-edge] {msg}", flush=True)


def load_options() -> dict:
    try:
        with open(os.path.join(DATA, "options.json"), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


OPTIONS = load_options()
BACKEND = str(OPTIONS.get("backend_url") or os.environ.get("BACKEND_URL", "") or "").rstrip("/")


def _supervisor_token() -> str:
    """The supervisor injects SUPERVISOR_TOKEN into the s6 container_environment;
    a process NOT launched through with-contenv misses the env. Fall back to
    the s6 environment file (read-only, never logged)."""
    tok = os.environ.get("SUPERVISOR_TOKEN", "")
    if tok:
        return tok
    try:
        with open("/run/s6/container_environment/SUPERVISOR_TOKEN", encoding="utf-8") as f:
            tok = f.read().strip()
    except OSError:
        pass
    return tok


SUP_TOKEN = _supervisor_token()
HA_REST = "http://supervisor/core/api"
HA_WS = "ws://supervisor/core/api/websocket"


# ---------------------------------------------------------------- enrollment

def generate_csr(cn: str) -> tuple:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode()
    return key_pem, csr_pem


def enroll(code: str, label: str) -> dict:
    """One-time enrollment: local key -> CSR -> /edge/enrollments/complete."""
    cn = "box-" + "".join(random.choices("abcdefghjkmnpqrstuvwxyz23456789", k=10))
    key_pem, csr_pem = generate_csr(cn)
    log("enrolling (code set) ...")
    res = requests.post(
        f"{BACKEND}/edge/enrollments/complete",
        # "" (never None): the backend zod rejects null for an empty label
        json={"code": code, "csr": csr_pem, "label": label or ""},
        timeout=60,
    )
    if res.status_code != 200:
        raise RuntimeError(f"enrollment failed: {res.status_code} {res.text[:300]}")
    r = res.json()
    os.makedirs(DATA, exist_ok=True)
    with open(KEY_FILE, "w", encoding="utf-8") as f:
        f.write(key_pem)
    with open(CERT_FILE, "w", encoding="utf-8") as f:
        f.write(r["cert_pem"])
    with open(CA_FILE, "w", encoding="utf-8") as f:
        f.write(r["ca_pem"])
    state = {
        "device_id": r["device_id"],
        "home_id": r["home_id"],
        "device_secret": r["device_secret"],
        "broker": r["broker"],
        "topics": r["topics"],
        "cert_expires_at": r["cert_expires_at"],
        "version": VERSION,
    }
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f)
    log(f"enrolled: device_id={r['device_id']} home={r['home_id']} broker={r['broker']['host']}")
    return state


def load_state():
    try:
        with open(STATE_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None

# ---------------------------------------------------------------- store-and-forward queue

class Queue:
    """Append-only JSONL queue; the seq counter is monotonic per box (the
    backend dedupes on device_id+seq); events keep their original ts."""

    def __init__(self):
        self.lock = threading.Lock()
        self.pending: dict = {}
        self.acked: set = set()
        self._load()

    def _load(self) -> None:
        self.pending = {}
        try:
            with open(QUEUE_FILE, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                        self.pending[int(ev["seq"])] = ev
                    except Exception:
                        continue
        except FileNotFoundError:
            pass
        try:
            with open(SEQ_FILE, encoding="utf-8") as f:
                self.seq = int(f.read().strip())
        except Exception:
            self.seq = max(self.pending, default=-1)

    def _persist_seq(self) -> None:
        try:
            with open(SEQ_FILE, "w", encoding="utf-8") as f:
                f.write(str(self.seq))
        except OSError:
            pass

    def enqueue(self, device_id: str, etype: str, payload: dict) -> dict:
        with self.lock:
            self.seq += 1
            self._persist_seq()
            ev = {
                "v": 1,
                "seq": self.seq,
                "device_id": device_id,
                "type": etype,
                "payload": payload,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            self.pending[self.seq] = ev
            try:
                with open(QUEUE_FILE, "a", encoding="utf-8") as f:
                    f.write(json.dumps(ev) + "\n")
            except OSError:
                pass
        return ev

    def ack(self, seq: int) -> None:
        with self.lock:
            self.acked.add(seq)

    def compact(self) -> None:
        """Rewrite the queue without the acked events (unacked stay)."""
        with self.lock:
            if not self.acked:
                return
            remaining = {s: e for s, e in self.pending.items() if s not in self.acked}
            self.acked.clear()
            self.pending = remaining
            try:
                with open(QUEUE_FILE, "w", encoding="utf-8") as f:
                    for s in sorted(remaining):
                        f.write(json.dumps(remaining[s]) + "\n")
            except OSError:
                pass

    def snapshot(self) -> list:
        with self.lock:
            return [self.pending[s] for s in sorted(self.pending)]

    @property
    def depth(self) -> int:
        with self.lock:
            return len(self.pending)


# ---------------------------------------------------------------- cloud HTTP helpers

def device_headers() -> dict:
    state = load_state()
    return {
        "x-device-id": state["device_id"],
        "x-device-secret": state["device_secret"],
        "content-type": "application/json",
    }


def post_heartbeat(mqtt_connected: bool) -> None:
    state = load_state()
    if not state:
        return
    try:
        requests.post(
            f"{BACKEND}/edge/boxes/heartbeat",
            headers=device_headers(),
            json={
                "version": VERSION,
                "uptime_s": int(time.monotonic()),
                "queue_depth": queue.depth,
                "mqtt_connected": mqtt_connected,
            },
            timeout=20,
        )
    except Exception:
        pass


def post_command_result(command_id: str, status: str, output: str = "") -> None:
    try:
        requests.post(
            f"{BACKEND}/edge/boxes/command-result",
            headers=device_headers(),
            # 100k (was 500): the tv_screen_dump/tv_screen_ocr results carry
            # the on-screen text + bounds JSON (the profile pickers) — text
            # only, NEVER an image.
            json={"command_id": command_id, "status": status, "output": output[:100000]},
            timeout=20,
        )
    except Exception:
        pass


def ha_ws_call(msg_type: str, timeout: float = 25) -> list:
    """One-off HA WS request (2026.12: the registries are WS-ONLY - the REST
    /api/config/*_registry endpoints return 404). Own short-lived connection,
    never shared with the watcher loop."""
    import websocket as ws
    try:
        sock = ws.create_connection(HA_WS, timeout=timeout)
    except Exception:
        return []
    try:
        authed = False
        for _ in range(5):
            raw = sock.recv()
            if not raw:
                break
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if msg.get("type") == "auth_required":
                sock.send(json.dumps({"type": "auth", "access_token": SUP_TOKEN}))
            elif msg.get("type") == "auth_ok":
                authed = True
                break
            elif msg.get("type") == "auth_invalid":
                break
        if not authed:
            return []
        sock.send(json.dumps({"id": 997, "type": msg_type}))
        while True:
            raw = sock.recv()
            if not raw:
                return []
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            if msg.get("id") == 997:
                if msg.get("success"):
                    return list(msg.get("result") or [])
                return []
    except Exception:
        return []
    finally:
        try:
            sock.close()
        except Exception:
            pass


def list_ha_entities() -> list:
    """The enriched candidates: the /api/states + the entity/device/area
    registries OVER THE WS (the grouping + the manufacturer/model/area
    context the backend auto-mapping needs)."""
    auth = {"Authorization": f"Bearer {SUP_TOKEN}"}
    res = requests.get(f"{HA_REST}/states", headers=auth, timeout=20)
    res.raise_for_status()
    states = res.json()

    entity_reg = {e["entity_id"]: e for e in ha_ws_call("config/entity_registry/list")}
    device_reg = {d["id"]: d for d in ha_ws_call("config/device_registry/list")}
    area_reg = {a["area_id"]: a for a in ha_ws_call("config/area_registry/list")}
    if not entity_reg or not device_reg:
        log(f"WARN registries incomplete via WS: entity={len(entity_reg)} device={len(device_reg)} area={len(area_reg)}")

    wanted = {"binary_sensor", "sensor", "switch", "light", "media_player", "climate", "cover", "fan"}
    out = []
    for st in states:
        entity_id = st.get("entity_id", "")
        domain = entity_id.split(".")[0]
        if domain not in wanted:
            continue
        reg = entity_reg.get(entity_id, {})
        dev_id = reg.get("device_id")
        dev = device_reg.get(dev_id, {}) if dev_id else {}
        area_id = dev.get("area_id")
        area = area_reg.get(area_id, {}).get("name") if area_id else None
        attr = st.get("attributes", {}) or {}
        out.append({
            "entity_id": entity_id,
            "domain": domain,
            "name": attr.get("friendly_name", entity_id),
            "device_class": attr.get("device_class") or "",
            "model": dev.get("model") or "",
            "device_id": dev_id or "",
            "manufacturer": dev.get("manufacturer") or "",
            "area": area or "",
            "unit": attr.get("unit_of_measurement") or "",
            "platform": reg.get("platform") or "",
            "entity_category": reg.get("entity_category") or "",
            "disabled": bool(reg.get("disabled_by")),
        })
    return out


def post_candidates() -> None:
    try:
        entities = list_ha_entities()
        res = requests.post(
            f"{BACKEND}/edge/boxes/candidates",
            headers=device_headers(),
            json={"entities": entities},
            timeout=30,
        )
        if res.status_code == 200:
            log(f"candidates synced ({len(entities)} entities)")
        else:
            log(f"candidates sync rejected: {res.status_code} {res.text[:200]}")
    except Exception as e:
        log(f"candidates sync failed: {e}")


def ha_service(domain: str, service: str, data: dict) -> None:
    res = requests.post(
        f"{HA_REST}/services/{domain}/{service}",
        headers={"Authorization": f"Bearer {SUP_TOKEN}", "content-type": "application/json"},
        json=data,
        timeout=20,
    )
    res.raise_for_status()


# ---------------------------------------------------------------- entity mapping + commands

G: dict = {"mapping": [], "mids": {}, "mqtt_connected": False}


def entity_event(entry: dict, state: str):
    """HA entity state -> normalized Oria event (type, payload)."""
    t = entry.get("type")
    if t == "door":
        if state == "on":
            return ("door_opened", {"open": True})
        if state == "off":
            return ("door_closed", {"open": False})
        return None
    if t == "presence":
        return ("presence", {"present": state == "on"})
    if t == "plug":
        try:
            return ("power_usage", {"watts": float(state)})
        except ValueError:
            return None
    if t in ("temperature", "probe"):
        try:
            return ("temperature", {"celsius": float(state)})
        except ValueError:
            return None
    if t == "humidity":
        try:
            return ("humidity", {"percent": float(state)})
        except ValueError:
            return None
    return None


def mapping_target(key: str) -> str:
    for entry in G.get("mapping", []):
        if entry.get(key):
            return str(entry[key])
    return ""


def tv_entity() -> str:
    """The androidtv media_player entity (mapped in the console wizard)."""
    return mapping_target("media_player_entity")


def tv_adb(command: str) -> None:
    """Run a raw ADB shell command on the Fire TV via the HA androidtv
    integration (the ADB session stays between HA and the stick - LOCAL)."""
    ent = tv_entity()
    if not ent:
        raise RuntimeError("aucun lecteur TV (media_player androidtv) mappé")
    ha_service("androidtv", "adb_command", {"entity_id": ent, "command": command})


def adb_output(wait_s: float = 6.0, poll_s: float = 1.0) -> str:
    """The androidtv integration stores the LAST adb_command output in the
    media_player's adb_response attribute (asynchronously) - poll it briefly.
    The raw output stays on the box (never logged, never sent as-is)."""
    ent = tv_entity()
    deadline = time.monotonic() + wait_s
    last = ""
    while time.monotonic() < deadline:
        try:
            st = requests.get(f"{HA_REST}/states/{ent}", headers={"Authorization": f"Bearer {SUP_TOKEN}"}, timeout=10)
            last = str(st.json().get("attributes", {}).get("adb_response", ""))
        except Exception:
            pass
        if last:
            return last
        time.sleep(poll_s)
    return last


def ui_items_from_xml(xml_text: str) -> list:
    """The on-screen TEXT nodes + their bounds from a uiautomator dump XML.
    Text only - the profile picker needs the names and the tile positions."""
    items = []
    try:
        root = ET.fromstring(xml_text)
        for node in root.iter("node"):
            text = (node.attrib.get("text") or "").strip()
            bounds = node.attrib.get("bounds", "")
            m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", bounds)
            if not text or not m:
                continue
            items.append({
                "text": text[:60],
                "l": int(m.group(1)),
                "t": int(m.group(2)),
                "r": int(m.group(3)),
                "b": int(m.group(4)),
                "clickable": node.attrib.get("clickable") == "true",
            })
    except Exception:
        pass
    return items


# The androidtv volume/pause recipes: on the 2026.12 androidtv integration the
# media_player.volume_set/volume_up services return 400 and media_play_pause
# is a silent no-op - the ADB keyevents are the working path (live-tested on
# the Fire Stick: keyevent 24 = volume up, 85 = play/pause, 164 = mute).
VOLUME_LAST: dict = {"level": 0.5}


def tv_media_player(service: str, data: dict) -> None:
    ent = tv_entity()
    if not ent:
        raise RuntimeError("aucun lecteur TV (media_player androidtv) mappé")
    ha_service("media_player", service, {"entity_id": ent, **data})


def ha_state(entity_id: str) -> str:
    """One entity's state — the unavailable pre-check: a dead bulb must FAIL
    FAST (5 s tool budget) instead of hanging the HA service call for 20 s."""
    res = requests.get(f"{HA_REST}/states/{entity_id}", headers={"Authorization": f"Bearer {SUP_TOKEN}"}, timeout=10)
    res.raise_for_status()
    return str(res.json().get("state", ""))


def execute_command(cmd: dict) -> None:
    cid = cmd.get("command_id", "")
    ctype = cmd.get("type", "")
    payload = cmd.get("payload", {}) or {}
    try:
        if ctype == "announce":
            text = str(payload.get("text", ""))
            mp = str(payload.get("media_player") or mapping_target("media_player_entity"))
            if not text or not mp:
                raise RuntimeError("texte ou lecteur (media_player) manquant")
            ha_service("tts", "speak", {"entity_id": mp, "media_player_entity_id": mp, "message": text})
            log(f"announce spoken ({len(text)} chars)")
            post_command_result(cid, "done", "spoken")
        elif ctype in ("lamp_on", "lamp_off"):
            light = str(payload.get("light_entity") or mapping_target("light_entity"))
            if not light:
                raise RuntimeError("aucune lampe mappée")
            if ha_state(light) == "unavailable":
                log(f"lamp skipped (unavailable): {light}")
                post_command_result(cid, "failed", "unavailable")
                return
            ha_service("light", "turn_on" if ctype == "lamp_on" else "turn_off", {"entity_id": light})
            log(f"lamp {'on' if ctype == 'lamp_on' else 'off'}: {light}")
            post_command_result(cid, "done", light)
        elif ctype == "lamp_brightness":
            light = str(payload.get("light_entity") or mapping_target("light_entity"))
            if not light:
                raise RuntimeError("aucune lampe mappée")
            if ha_state(light) == "unavailable":
                log(f"lamp skipped (unavailable): {light}")
                post_command_result(cid, "failed", "unavailable")
                return
            # the honest no-dimming refusal: a light without a brightness
            # attribute cannot be dimmed (the capability is read from HA)
            try:
                st = requests.get(f"{HA_REST}/states/{light}", headers={"Authorization": f"Bearer {SUP_TOKEN}"}, timeout=10)
                attrs = st.json().get("attributes", {})
            except Exception:
                attrs = {}
            if "brightness" not in attrs and "supported_color_modes" not in attrs:
                log(f"lamp has no dimming: {light}")
                post_command_result(cid, "failed", "no_dimming")
                return
            pct = float(payload.get("brightness_pct", 50))
            b = round(255 * max(0.0, min(100.0, pct)) / 100)
            ha_service("light", "turn_on", {"entity_id": light, "brightness": b})
            log(f"lamp brightness: {light} -> {pct}%")
            post_command_result(cid, "done", str(int(pct)))
        elif ctype == "test_event":
            st = load_state()
            queue.enqueue(st["device_id"], "test", {})
            post_command_result(cid, "done", "test event published")
        elif ctype == "list_entities":
            post_candidates()
            post_command_result(cid, "done", "candidates synced")
        elif ctype in ("switch_on", "switch_off"):
            sw = str(payload.get("switch_entity") or mapping_target("switch_entity"))
            if not sw:
                raise RuntimeError("aucune prise mappée")
            if ha_state(sw) == "unavailable":
                log(f"switch skipped (unavailable): {sw}")
                post_command_result(cid, "failed", "unavailable")
                return
            ha_service("switch", "turn_on" if ctype == "switch_on" else "turn_off", {"entity_id": sw})
            log(f"switch {'on' if ctype == 'switch_on' else 'off'}: {sw}")
            post_command_result(cid, "done", sw)
        elif ctype == "get_states":
            ids = list(payload.get("entity_ids", []) or [])
            res = requests.get(f"{HA_REST}/states", headers={"Authorization": f"Bearer {SUP_TOKEN}"}, timeout=20)
            res.raise_for_status()
            states = {st.get("entity_id", ""): str(st.get("state", "")) for st in res.json() if st.get("entity_id", "") in ids}
            log(f"get_states: {len(states)} entities")
            post_command_result(cid, "done", json.dumps(states)[:500])
        # ---- media-TV track (docs/media-tv.md): the Fire TV via the HA
        # androidtv/ADB integration - all LOCAL, outbound-only cloud side ----
        elif ctype == "tv_power_on":
            tv_media_player("turn_on", {})
            log("tv power on")
            post_command_result(cid, "done", "tv on")
        elif ctype == "tv_power_off":
            tv_media_player("turn_off", {})
            log("tv power off")
            post_command_result(cid, "done", "tv off")
        elif ctype == "tv_youtube_play":
            # DJ MODE (2026-12-24): play a video in the OFFICIAL YouTube app on
            # the Fire TV via the ADB deep link (no downloads, no extraction).
            # The Fire TV carries the AMAZON-curated package
            # com.amazon.firetv.youtube - so the deep link resolves the handler
            # (no explicit package). The ack goes out IMMEDIATELY (the demo
            # needs the fast confirmation); the verify reads HA's adb_response
            # attribute afterwards (tv_adb() returns nothing - the ADB output
            # arrives through the androidtv integration's state attribute).
            vid = str(payload.get("video_id", "")).strip()
            if not vid:
                raise RuntimeError("video_id manquant")
            try:
                st = requests.get(f"{HA_REST}/states/{tv_entity()}", headers={"Authorization": f"Bearer {SUP_TOKEN}"}, timeout=10)
                state = st.json().get("state", "")
            except Exception:
                state = ""
            if state == "off":
                tv_adb("input keyevent 26")  # KEYCODE_POWER to wake the stick/TV
                time.sleep(1.5)
            cap = float(payload.get("max_volume", 50)) / 100.0
            tv_adb(f'am start -a android.intent.action.VIEW -d "https://www.youtube.com/watch?v={vid}"')
            # the cap contract (0.1.22): the cap must NEVER be silently skipped.
            # The launch happens first, then the cap gets one retry, and if it
            # still fails the volume is stepped DOWN by the keyevents to a
            # safe floor - never an unknown volume.
            capped = False
            for attempt in range(2):
                try:
                    ha_service("media_player", "volume_set", {"entity_id": tv_entity(), "volume_level": min(cap, 0.6)})
                    capped = True
                    break
                except Exception as ve:
                    log(f"tv volume cap attempt {attempt + 1} failed: {ve}")
                    time.sleep(1)
            if not capped:
                for _ in range(8):
                    tv_adb("input keyevent 25")  # KEYCODE_VOLUME_DOWN
                log("tv volume cap: the keyevent fallback (8x volume down)")
            log(f"tv youtube play: {vid} (cap {cap*100}%)")
            post_command_result(cid, "done", vid)
            # the best-effort verify (after the ack): the playing state
            time.sleep(2)
            tv_adb("dumpsys activity activities | grep -i youtube")
            time.sleep(2)
            try:
                st2 = requests.get(f"{HA_REST}/states/{tv_entity()}", headers={"Authorization": f"Bearer {SUP_TOKEN}"}, timeout=10)
                resp = str(st2.json().get("attributes", {}).get("adb_response", ""))
            except Exception:
                resp = ""
            log(f"tv youtube verify: {'OK' if 'youtube' in resp.lower() else 'FAIL'} ({resp[:100]})")
        elif ctype == "tv_youtube_next":
            tv_adb("input keyevent 87")  # KEYCODE_MEDIA_NEXT
            post_command_result(cid, "done", "next")
        elif ctype == "tv_youtube_previous":
            tv_adb("input keyevent 88")  # KEYCODE_MEDIA_PREVIOUS
            post_command_result(cid, "done", "previous")
        elif ctype == "tv_youtube_pause":
            tv_adb("input keyevent 85")  # KEYCODE_MEDIA_PLAY_PAUSE
            post_command_result(cid, "done", "pause/resume")
        elif ctype == "tv_volume":
            level = float(payload.get("level", 0.5))
            level = max(0.0, min(1.0, level))
            delta = level - VOLUME_LAST["level"]
            VOLUME_LAST["level"] = level
            key = 24 if delta >= 0 else 25  # KEYCODE_VOLUME_UP / DOWN
            steps = max(1, min(10, int(round(abs(delta) * 10))))
            for _ in range(steps):
                tv_adb(f"input keyevent {key}")
            log(f"tv volume {level} (keyevent {key} x{steps})")
            post_command_result(cid, "done", f"volume {level}")
        elif ctype == "tv_mute":
            tv_adb("input keyevent 164")  # KEYCODE_MUTE
            post_command_result(cid, "done", "muted")
        elif ctype == "tv_play_pause":
            tv_adb("input keyevent 85")  # KEYCODE_MEDIA_PLAY_PAUSE
            post_command_result(cid, "done", "play/pause")
        elif ctype == "tv_back":
            tv_adb("BACK")
            post_command_result(cid, "done", "back")
        elif ctype == "tv_home":
            tv_adb("HOME")
            post_command_result(cid, "done", "home")
        elif ctype == "tv_launch_app":
            app = str(payload.get("app", ""))
            pkg = str(payload.get("pkg", ""))
            if not app:
                raise RuntimeError("app manquant")
            mp = str(mapping_target("media_player_entity"))
            if not mp:
                post_command_result(cid, "failed", "no_tv")
                return
            try:
                st = requests.get(f"{HA_REST}/states/{mp}", headers={"Authorization": f"Bearer {SUP_TOKEN}"}, timeout=10)
                sources = st.json().get("attributes", {}).get("source_list", [])
            except Exception:
                sources = []
            if sources:
                hit = next((s for s in sources if s.lower() == app.lower() or app.lower() in s.lower()), None)
                if hit:
                    ha_service("media_player", "select_source", {"entity_id": mp, "source": hit})
                    log(f"tv launch: {hit}")
                    post_command_result(cid, "done", hit)
                    return
            # the source_list fallback (2026-12-26, live-verified need): the
            # Fire TV's source_list is often EMPTY - wake the stick and
            # monkey-launch the ALLOWLISTED package instead (the backend sends
            # the pkg; the wake fixes the old "empty pm output on a sleeping
            # TV" unreliability).
            if not pkg:
                log(f"tv app not installed: {app} (sources={sources})")
                post_command_result(cid, "failed", "app_not_installed")
                return
            tv_adb("input keyevent 26")  # KEYCODE_POWER to wake the stick/TV
            time.sleep(1.5)
            tv_adb(f"monkey -p {pkg} -c android.intent.category.LAUNCHER 1")
            out = adb_output(wait_s=8.0)
            if "Events injected" in out:
                log(f"tv launch fallback: {app} ({pkg})")
                post_command_result(cid, "done", app)
                return
            log(f"tv launch fallback failed: {app} ({pkg}) monkey={out[:80]!r}")
            post_command_result(cid, "failed", "app_not_installed")
        elif ctype == "tv_deep_link":
            url = str(payload.get("url", ""))
            if not url:
                raise RuntimeError("url manquant")
            # the Canal+ live channels: the explicit component skips the app
            # chooser (two handlers register tvchannels:// on the Fire TV)
            if url.startswith("tvchannels://"):
                tv_adb(f'am start -n com.canal.android.canal/com.canal.ui.tv.TvMainActivity -a android.intent.action.VIEW -d "{url}"')
            else:
                tv_adb(f'am start -a android.intent.action.VIEW -d "{url}"')
            log(f"tv deep link: {url[:80]}")
            post_command_result(cid, "done", "deep link sent")
        elif ctype == "tv_channel_up":
            tv_adb("input keyevent 166")  # KEYCODE_CHANNEL_UP
            log("tv channel up")
            post_command_result(cid, "done", "chaîne suivante")
        elif ctype == "tv_channel_down":
            tv_adb("input keyevent 167")  # KEYCODE_CHANNEL_DOWN
            log("tv channel down")
            post_command_result(cid, "done", "chaîne précédente")
        elif ctype == "tv_adb_input":
            text = str(payload.get("text", "")).replace(" ", "%s")
            if not text:
                raise RuntimeError("texte manquant")
            tv_adb(f"input text {text}")
            post_command_result(cid, "done", "text sent")
        elif ctype == "tv_screen_dump":
            # The profile-picker detection (2026-12-26): the on-screen TEXT +
            # bounds via uiautomator. NEVER a screenshot here - the OCR
            # fallback is the separate tv_screen_ocr command. The XML lives
            # only between the dump and the parse (the file is deleted).
            tv_adb("uiautomator dump /sdcard/oria_ui.xml && cat /sdcard/oria_ui.xml")
            xml_text = adb_output(wait_s=15.0)
            tv_adb("rm -f /sdcard/oria_ui.xml")
            items = ui_items_from_xml(xml_text)
            if not items:
                post_command_result(cid, "done", json.dumps({"items": []}))
                return
            post_command_result(cid, "done", json.dumps({"items": items}))
        elif ctype == "tv_screen_ocr":
            # The OCR fallback (2026-12-26): screencap -> base64 -> the cloud
            # screen-ocr endpoint (Azure AI Vision, EU) -> the text lines.
            # TRANSIENT: the image bytes exist ONLY in memory between the
            # adb_response read and the HTTP call, then they are dropped
            # (never written to disk, never logged).
            tv_adb("screencap -p /sdcard/oria_scr.png && base64 /sdcard/oria_scr.png")
            b64 = adb_output(wait_s=25.0)
            tv_adb("rm -f /sdcard/oria_scr.png")
            if not b64:
                post_command_result(cid, "failed", "no_screencap")
                return
            try:
                res = requests.post(
                    f"{BACKEND}/edge/boxes/screen-ocr",
                    headers=device_headers(),
                    json={"image_b64": b64},
                    timeout=120,
                )
                if res.status_code != 200:
                    post_command_result(cid, "failed", f"ocr_{res.status_code}")
                    return
                lines = res.json().get("lines", [])
                post_command_result(cid, "done", json.dumps({"lines": lines}))
            except Exception:
                post_command_result(cid, "failed", "ocr_error")
            finally:
                del b64  # the image bytes dropped at once (transient)
        elif ctype == "tv_profile_select":
            # The D-pad navigation to the chosen profile tile (2026-12-26):
            # the backend computed the grid steps from the tile bounds. Then
            # verify the picker is gone (the profile names no longer on the
            # screen). Never a PIN here - the senior types it on the real
            # remote if a locked profile asks for it.
            right = max(0, int(payload.get("right", 0) or 0))
            down = max(0, int(payload.get("down", 0) or 0))
            left = max(0, int(payload.get("left", 0) or 0))
            up = max(0, int(payload.get("up", 0) or 0))
            names = [str(n) for n in payload.get("names", []) or []]
            for _ in range(right):
                tv_adb("input keyevent 22")  # KEYCODE_DPAD_RIGHT
            for _ in range(down):
                tv_adb("input keyevent 20")  # KEYCODE_DPAD_DOWN
            for _ in range(left):
                tv_adb("input keyevent 21")  # KEYCODE_DPAD_LEFT
            for _ in range(up):
                tv_adb("input keyevent 19")  # KEYCODE_DPAD_UP
            tv_adb("input keyevent 23")  # KEYCODE_DPAD_CENTER (select)
            time.sleep(2.5)
            tv_adb("uiautomator dump /sdcard/oria_ui.xml && cat /sdcard/oria_ui.xml")
            xml_text = adb_output(wait_s=12.0)
            tv_adb("rm -f /sdcard/oria_ui.xml")
            texts = {i["text"].lower() for i in ui_items_from_xml(xml_text)}
            gone = not names or not any(n.lower() in texts for n in names)
            post_command_result(cid, "done", "picker_gone" if gone else "picker_still")
        else:
            post_command_result(cid, "failed", f"type inconnu {ctype}")
    except Exception as e:
        log(f"command {ctype} failed: {e}")
        post_command_result(cid, "failed", str(e)[:300])


# ---------------------------------------------------------------- MQTT (outbound only)

def publish_queued(client: mqtt.Client) -> None:
    state = load_state()
    for ev in queue.snapshot():
        info = client.publish(state["topics"]["events"], json.dumps(ev), qos=1)
        if info.rc == mqtt.MQTT_ERR_SUCCESS and info.mid:
            G["mids"][info.mid] = int(ev["seq"])


def on_connect(client, userdata, flags, reason_code, properties=None):
    state = load_state()
    if reason_code != 0:
        # The broker refuses a FRESH client for a few seconds after the
        # registration (eventual consistency) - this is INFO, not an error:
        # back off and retry.
        G["mqtt_connected"] = False
        log(f"broker not ready yet (rc={reason_code}) - retrying in 15 s")
        def _retry():
            try:
                client.connect_async(state["broker"]["host"],
                                     int(state["broker"].get("port", 8883)),
                                     keepalive=60)
            except Exception as e:
                log(f"mqtt retry connect failed: {e}")
        threading.Timer(15, _retry).start()
        return
    G["mqtt_connected"] = True
    log("mqtt connected (TLS 8883)")
    client.subscribe(state["topics"]["commands"], qos=1)
    publish_queued(client)  # store-and-forward flush


def on_disconnect(client, userdata, disconnect_flags, reason_code, properties=None):
    G["mqtt_connected"] = False
    log(f"mqtt disconnected rc={reason_code} (reconnect + queue keep events)")


def on_publish(client, userdata, mid, reason_code, properties=None):
    seq = G["mids"].pop(mid, None)
    if seq is not None:
        queue.ack(seq)


def on_message(client, userdata, msg):
    try:
        cmd = json.loads(msg.payload.decode("utf-8"))
        log(f"command received: {cmd.get('type')} {cmd.get('command_id')}")
        threading.Thread(target=execute_command, args=(cmd,), daemon=True).start()
    except Exception as e:
        log(f"bad command payload: {e}")


def build_client() -> mqtt.Client:
    state = load_state()
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,
                    client_id=state["broker"]["client_id"],
                    protocol=mqtt.MQTTv311, clean_session=True)
    # The broker reads the auth name from the CONNECT username; the cert is the
    # transport-level client auth (the edge CA) - no ca_certs here (the SERVER
    # cert is public-CA signed, verified against the system bundle).
    c.username_pw_set(username=state["broker"].get("username", state["broker"]["client_id"]))
    c.tls_set(certfile=CERT_FILE, keyfile=KEY_FILE)
    c.on_connect = on_connect
    c.on_disconnect = on_disconnect
    c.on_publish = on_publish
    c.on_message = on_message
    c.reconnect_delay_set(min_delay=5, max_delay=300)
    c.connect_async(state["broker"]["host"], int(state["broker"].get("port", 8883)), keepalive=60)
    c.loop_start()
    return c


# ---------------------------------------------------------------- heartbeat + config loops

def heartbeat_loop(client: mqtt.Client) -> None:
    while True:
        time.sleep(HEARTBEAT_S)
        try:
            state = load_state()
            hb = {
                "v": 1,
                "device_id": state["device_id"],
                "home_id": state["home_id"],
                "version": VERSION,
                "uptime_s": int(time.monotonic()),
                "queue_depth": queue.depth,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            if G["mqtt_connected"]:
                client.publish(state["topics"]["heartbeat"], json.dumps(hb), qos=1)
        except Exception:
            pass
        post_heartbeat(G["mqtt_connected"])


def config_loop() -> None:
    last_mapping = None
    first = True
    while True:
        # the FIRST fetch is immediate: after a (re)boot the mapping + the
        # pending commands must be there at once (the 5-min wait made the
        # lamp/tv commands fail with "aucun ... mappé" right after a restart).
        if not first:
            time.sleep(CONFIG_POLL_S)
        first = False
        try:
            res = requests.get(f"{BACKEND}/edge/boxes/config", headers=device_headers(), timeout=30)
            if res.status_code == 200:
                cfg = res.json()
                if isinstance(cfg.get("mapping"), list):
                    m = cfg["mapping"]
                    if m != last_mapping:
                        G["mapping"] = m
                        last_mapping = m
                        log(f"remote config: {len(m)} mapped entities")
                        _sync_mapped_states()  # the mapping changed -> the fresh states
                for cmd in cfg.get("commands", []) or []:
                    threading.Thread(target=execute_command, args=(cmd,), daemon=True).start()
        except Exception:
            pass


def _sync_mapped_states() -> None:
    """After a (re)connect or a mapping change: fetch the mapped entities'
    current states and emit the CHANGES vs the last known - no state_changed
    event is lost while the WS was down."""
    state = load_state()
    mapping = G.get("mapping", [])
    if not mapping:
        return
    try:
        res = requests.get(f"{HA_REST}/states", headers={"Authorization": f"Bearer {SUP_TOKEN}"}, timeout=20)
        res.raise_for_status()
    except Exception as e:
        log(f"state re-sync failed: {e}")
        return
    wanted = {e["entity_id"] for e in mapping}
    known = G.get("known_states", {})
    fresh: dict = {}
    for st in res.json():
        eid = st.get("entity_id", "")
        if eid in wanted:
            fresh[eid] = str(st.get("state", ""))
    for eid, val in fresh.items():
        if known.get(eid) != val:
            entry = next((e for e in mapping if e.get("entity_id") == eid), None)
            if entry:
                ev = entity_event(entry, val)
                if entry.get("type") == "plug" and entry.get("powers") and val == "off" and known.get(eid) != "off":
                    queue.enqueue(entry.get("device_id") or state["device_id"], "powered_off",
                                  {"entity_id": eid, "powers": entry.get("powers")})
                if ev:
                    etype, payload = ev
                    payload["entity_id"] = eid
                    queue.enqueue(entry.get("device_id") or state["device_id"], etype, payload)
                    log(f"state re-sync emitted: {eid} {etype}")
    G["known_states"] = fresh


# ---------------------------------------------------------------- HA WebSocket watcher

def ha_ws_loop() -> None:
    """Watch the mapped entities via the HA state_changed event stream.

    The HA WS protocol is STRICT: wait for auth_required -> send auth -> wait
    for auth_ok -> only THEN subscribe. Sending the subscribe immediately made
    the server drop the connection (the 0.1.0/0.1.1 reconnect loop)."""
    import websocket as ws  # websocket-client

    while True:
        try:
            sock = ws.create_connection(HA_WS, timeout=30)
            sock.settimeout(None)  # the client heartbeat below keeps the socket alive
            authed = False
            reason = "server closed"
            for _ in range(5):
                raw = sock.recv()
                if not raw:
                    break
                try:
                    msg = json.loads(raw)
                except Exception:
                    continue
                if msg.get("type") == "auth_required":
                    sock.send(json.dumps({"type": "auth", "access_token": SUP_TOKEN}))
                elif msg.get("type") == "auth_ok":
                    authed = True
                    break
                elif msg.get("type") == "auth_invalid":
                    reason = f"auth_invalid: {str(msg.get('message', ''))[:120]}"
                    break
            if not authed:
                log(f"ha websocket auth failed ({reason}) - token present: {'yes' if SUP_TOKEN else 'NO'}")
                try:
                    sock.close()
                except Exception:
                    pass
                time.sleep(15)
                continue
            sock.send(json.dumps({"id": 1, "type": "subscribe_events", "event_type": "state_changed"}))
            log("home assistant websocket connected + subscribed")
            by_entity = {e.get("entity_id"): e for e in G.get("mapping", [])}
            state = load_state()
            # no state_changed event is lost across the reconnect: re-fetch the
            # mapped entities' states and emit the changes.
            _sync_mapped_states()
            # the client heartbeat: the HA server drops silent connections
            # ("Connection timed out") - ping every 30 s.
            ping_id = [100]
            def _heartbeat() -> None:
                while True:
                    time.sleep(30)
                    try:
                        ping_id[0] += 1
                        sock.send(json.dumps({"id": ping_id[0], "type": "ping"}))
                    except Exception:
                        return
            threading.Thread(target=_heartbeat, daemon=True).start()
            while True:
                raw = sock.recv()
                if not raw:
                    reason = "server closed the connection"
                    break
                try:
                    msg = json.loads(raw)
                except Exception:
                    continue
                if msg.get("type") == "ping":
                    sock.send(json.dumps({"type": "pong", "id": msg.get("id")}))
                    continue
                if msg.get("type") == "event" and msg.get("id") == 1:
                    data = (msg.get("event", {}) or {}).get("data", {}) or {}
                    entity_id = data.get("entity_id", "")
                    entry = by_entity.get(entity_id)
                    if not entry:
                        continue
                    new_state = data.get("new_state") or {}
                    raw_val = str(new_state.get("state", ""))
                    # remember the last emitted value so the next reconnect's
                    # re-sync only emits the REAL changes
                    G.setdefault("known_states", {})[entity_id] = raw_val
                    ev = entity_event(entry, raw_val)
                    # the plug-off correlation: a mapped plug with `powers`
                    # (fridge probe etc.) just went off -> the family alert
                    if (entry.get("type") == "plug" and entry.get("powers") and raw_val == "off"
                            and G.setdefault("known_states", {}).get(entity_id) != "off"):
                        queue.enqueue(entry.get("device_id") or state["device_id"], "powered_off",
                                      {"entity_id": entity_id, "powers": entry.get("powers")})
                    if not ev:
                        continue
                    etype, payload = ev
                    payload["entity_id"] = entity_id
                    queue.enqueue(entry.get("device_id") or state["device_id"], etype, payload)
                    if G["mqtt_connected"]:
                        client_global = G.get("client")
                        if client_global:
                            info = client_global.publish(state["topics"]["events"], json.dumps(queue.snapshot()[-1]), qos=1)
                            if info.mid:
                                G["mids"][info.mid] = queue.snapshot()[-1]["seq"]
        except Exception as e:
            log(f"ha websocket disconnected ({e}) - retry in 10 s")
        time.sleep(10)


# ---------------------------------------------------------------- main

def main() -> None:
    global queue
    queue = Queue()
    # Diagnostic only - NEVER the token value. The HA REST/WS calls need the
    # SUPERVISOR_TOKEN (env or the s6 container_environment file).
    log(f"supervisor token: {'present' if SUP_TOKEN else 'MISSING - check homeassistant_api: true + restart the add-on'}")
    state = load_state()
    if not state:
        code = str(OPTIONS.get("enrollment_code", "")).strip()
        if not code:
            log("FATAL: add-on pas encore enrôlé - ouvrez Configuration de l'add-on, "
                "collez le code d'enrôlement, puis redémarrez l'add-on.")
            time.sleep(60)
            raise SystemExit(1)
        state = enroll(code, str(OPTIONS.get("label", "")))
    log(f"oria edge {VERSION} - device_id={state['device_id']} home={state['home_id']}")

    client = build_client()
    G["client"] = client
    threading.Thread(target=heartbeat_loop, args=(client,), daemon=True).start()
    threading.Thread(target=config_loop, daemon=True).start()
    threading.Thread(target=ha_ws_loop, daemon=True).start()
    # the initial candidates sync helps the console pairing wizard immediately
    threading.Thread(target=post_candidates, daemon=True).start()

    while True:
        time.sleep(30)
        queue.compact()
        if queue.depth and G["mqtt_connected"]:
            publish_queued(client)  # retry loop safety net


if __name__ == "__main__":
    queue = Queue()
    main()

