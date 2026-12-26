"""Prototype FL coordinator. Stores metadata-only participant summaries, never raw browsing events."""
import json
import os
import time
import math
import hmac
import hashlib
import re
from aiohttp import web

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
participants = {}
nonces = {}
global_model = {"status": {}, "path_depth": {}, "round": 0, "updated_at": None, "participants": 0, "samples": 0}


def connect_db():
    if not DATABASE_URL:
        return None
    import psycopg
    return psycopg.connect(DATABASE_URL, connect_timeout=10)


def ensure_db():
    con = connect_db()
    if con is None:
        return
    with con:
        con.execute("""CREATE TABLE IF NOT EXISTS device_keys (
            device_id TEXT PRIMARY KEY, device_key TEXT NOT NULL,
            display_name TEXT NOT NULL, created_at BIGINT NOT NULL)""")
        con.execute("""CREATE TABLE IF NOT EXISTS participant_latest (
            device_id TEXT PRIMARY KEY, display_name TEXT NOT NULL,
            model JSONB NOT NULL, sample_count INTEGER NOT NULL DEFAULT 0,
            last_seen BIGINT NOT NULL)""")
        con.execute("""CREATE TABLE IF NOT EXISTS contribution_history (
            id BIGSERIAL PRIMARY KEY, device_id TEXT NOT NULL,
            display_name TEXT NOT NULL, model JSONB NOT NULL,
            sample_count INTEGER NOT NULL, received_at BIGINT NOT NULL)""")
        con.execute("""CREATE TABLE IF NOT EXISTS global_model_history (
            round INTEGER PRIMARY KEY, model JSONB NOT NULL, received_at BIGINT NOT NULL)""")
    con.close()


def load_global_model():
    global global_model
    con = connect_db()
    if con is None: return
    with con:
        row = con.execute("SELECT model FROM global_model_history ORDER BY round DESC LIMIT 1").fetchone()
    con.close()
    if row:
        saved = row[0]
        if isinstance(saved, str): saved = json.loads(saved)
        if isinstance(saved, dict): global_model = saved


def validate_model(model):
    if not isinstance(model, dict) or set(model) - {"status", "path_depth", "sample_count"}:
        return None
    expected = {"status": {"2xx", "3xx", "4xx", "5xx", "other"},
                "path_depth": {"0", "1", "2", "3", "4"}}
    cleaned = {}
    for section, allowed in expected.items():
        values = model.get(section)
        if not isinstance(values, dict) or set(values) != allowed: return None
        parsed = {}
        for key, value in values.items():
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 1:
                return None
            parsed[key] = float(value)
        if abs(sum(parsed.values()) - 1.0) > 0.02: return None
        cleaned[section] = parsed
    try: count = int(model.get("sample_count", 0))
    except (TypeError, ValueError): return None
    if count < 25 or count > 10_000_000: return None
    cleaned["sample_count"] = count
    return cleaned


def read_participants():
    con = connect_db()
    if con is None:
        return list(participants.values())
    with con:
        rows = con.execute("SELECT device_id,display_name,model,sample_count,last_seen FROM participant_latest").fetchall()
    con.close()
    return [{"device_id":r[0],"name":r[1],"model":r[2],"sample_count":r[3],"last_seen":r[4]} for r in rows]


def aggregate():
    global global_model
    active = read_participants()
    if not active:
        return
    total = sum(max(1, int(p.get("sample_count", 1))) for p in active)
    merged = {"status": {}, "path_depth": {}}
    for section in ("status", "path_depth"):
        keys = set().union(*(p["model"].get(section, {}).keys() for p in active))
        for key in keys:
            merged[section][key] = sum(
                max(1, int(p.get("sample_count", 1))) * p["model"].get(section, {}).get(key, 0)
                for p in active
            ) / total
    previous_round = int(global_model.get("round", 0))
    if DATABASE_URL:
        con = connect_db()
        with con:
            row = con.execute("SELECT COALESCE(MAX(round),0) FROM global_model_history").fetchone()
            previous_round = int(row[0])
        con.close()
    global_model = {**merged, "round": previous_round + 1, "updated_at": int(time.time()),
                    "participants": len(active), "samples": total}
    con = connect_db()
    if con is not None:
        with con:
            con.execute("INSERT INTO global_model_history(round,model,received_at) VALUES(%s,%s,%s)",
                        (global_model["round"], json.dumps(global_model), global_model["updated_at"]))
        con.close()



async def register(request):
    try:
        data = await request.json()
    except Exception:
        return web.json_response({"error": "invalid JSON"}, status=400)

    if not isinstance(data, dict):
        return web.json_response({"error": "JSON object required"}, status=400)
    device = str(data.get("device_id", ""))
    key = str(data.get("device_key", ""))
    name = str(data.get("name", "")).strip()[:60]

    if not re.fullmatch(r"[a-f0-9-]{36}", device):
        return web.json_response({"error": "invalid device"}, status=400)
    if not re.fullmatch(r"[a-f0-9]{64}", key) or not name:
        return web.json_response({"error": "invalid registration"}, status=400)

    with connect_db() as con:
        row = con.execute(
            "SELECT device_key FROM device_keys WHERE device_id=%s",
            (device,)
        ).fetchone()
        if row and not hmac.compare_digest(row[0], key):
            return web.json_response({"error": "device already registered"}, status=409)
        con.execute("""
            INSERT INTO device_keys(device_id,device_key,display_name,created_at)
            VALUES(%s,%s,%s,%s)
            ON CONFLICT(device_id) DO UPDATE
            SET display_name=EXCLUDED.display_name
        """, (device, key, name, int(time.time())))

    return web.json_response({"registered": True})


async def update(request):
    raw = await request.read()
    device = request.headers.get("X-Device-ID", "")
    timestamp = request.headers.get("X-Timestamp", "")
    nonce = request.headers.get("X-Nonce", "")
    signature = request.headers.get("X-Signature", "")

    if len(raw) > 65536:
        return web.json_response({"error": "payload too large"}, status=413)
    if not re.fullmatch(r"[a-f0-9-]{36}", device):
        return web.json_response({"error": "unauthorized"}, status=401)
    if not timestamp.isdigit() or abs(time.time() - int(timestamp)) > 300:
        return web.json_response({"error": "expired timestamp"}, status=401)
    if not re.fullmatch(r"[a-f0-9]{32}", nonce):
        return web.json_response({"error": "invalid nonce"}, status=401)
    if not re.fullmatch(r"[a-f0-9]{64}", signature):
        return web.json_response({"error": "invalid signature"}, status=401)

    now = time.time()
    for old, expiry in list(nonces.items()):
        if expiry < now:
            del nonces[old]
    if (device, nonce) in nonces:
        return web.json_response({"error": "replayed request"}, status=409)

    with connect_db() as con:
        row = con.execute(
            "SELECT device_key,display_name FROM device_keys WHERE device_id=%s",
            (device,)
        ).fetchone()

    if not row:
        return web.json_response({"error": "device not registered"}, status=401)

    key, name = row
    message = timestamp.encode() + b"." + nonce.encode() + b"." + raw
    expected = hmac.new(bytes.fromhex(key), message, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return web.json_response({"error": "signature rejected"}, status=401)

    nonces[(device, nonce)] = now + 600

    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            return web.json_response({"error": "JSON object required"}, status=400)
    except Exception:
        return web.json_response({"error": "invalid JSON"}, status=400)

    if data.get("device_id") != device:
        return web.json_response({"error": "device mismatch"}, status=400)

    model_data = validate_model(data.get("model"))
    if not model_data:
        return web.json_response({"error": "invalid model summary"}, status=400)

    received = int(now)
    with connect_db() as con:
        con.execute("""
            INSERT INTO participant_latest
            (device_id,display_name,model,sample_count,last_seen)
            VALUES(%s,%s,%s,%s,%s)
            ON CONFLICT(device_id) DO UPDATE SET
            display_name=EXCLUDED.display_name,model=EXCLUDED.model,
            sample_count=EXCLUDED.sample_count,last_seen=EXCLUDED.last_seen
        """, (device, name, json.dumps(model_data), model_data["sample_count"], received))
        con.execute("""
            INSERT INTO contribution_history
            (device_id,display_name,model,sample_count,received_at)
            VALUES(%s,%s,%s,%s,%s)
        """, (device, name, json.dumps(model_data), model_data["sample_count"], received))

    aggregate()
    return web.json_response({"accepted": True, "round": global_model["round"]})


async def dashboard(request):
    active = read_participants()
    return web.json_response({"participants": [{"device_id": p["device_id"], "name": p["name"],
        "last_seen": p["last_seen"], "samples": p["sample_count"]} for p in active], "model": global_model})


async def model(request):
    return web.json_response(global_model)


async def home(request):
    from pathlib import Path
    return web.FileResponse(Path(__file__).with_name("dashboard.html"))


async def startup(app):
    ensure_db()
    load_global_model()


app = web.Application(client_max_size=1024 * 64)
app.on_startup.append(startup)
app.router.add_post("/api/register", register)
app.router.add_post("/api/update", update)
app.router.add_get("/api/dashboard", dashboard)
app.router.add_get("/api/model", model)
app.router.add_get("/api/health", lambda r: web.json_response({"status": "ok", "storage": "postgres" if DATABASE_URL else "memory-only"}))
app.router.add_get("/", home)
if __name__ == "__main__":
    web.run_app(app, host="0.0.0.0", port=int(os.getenv("PORT", "9000")))
