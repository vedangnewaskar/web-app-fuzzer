
"""Local opt-in passive metadata agent. Raw navigation metadata stays on-device."""

import asyncio
import json
import os
import re
import sqlite3
import uuid
import time
import sys
import stat
import hmac
import hashlib
import secrets

from pathlib import Path
from aiohttp import web, ClientSession

# Support both packaged execution and direct development execution.
try:
    from .ml_detector import train as train_ml, predict as predict_ml
    from .federated import sync_federated
except ImportError:
    from ml_detector import train as train_ml, predict as predict_ml
    from federated import sync_federated


ROOT = Path.home() / ".web-app-fuzzer"
ROOT.mkdir(parents=True, exist_ok=True)

try:
    ROOT.chmod(0o700)
except OSError:
    pass

DB = ROOT / "observations.sqlite3"
IDENTITY = ROOT / "identity.json"
GLOBAL_MODEL = ROOT / "global_model.json"

APP_ROOT = Path(
    getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1])
)


def configured_cloud_url():
    override = os.environ.get("FUZZER_FL_SERVER", "").strip()

    if override:
        return override.rstrip("/")

    config = APP_ROOT / "configs" / "cloud_server.txt"

    if config.exists():
        for line in config.read_text().splitlines():
            line = line.strip()

            if line and not line.startswith("#"):
                return line.rstrip("/")

    return "http://127.0.0.1:9000"


CLOUD_URL = configured_cloud_url()


def identity():
    if IDENTITY.exists():
        data = json.loads(IDENTITY.read_text())
    else:
        data = {
            "device_id": str(uuid.uuid4()),
            "name": "",
            "monitoring_enabled": False,
        }

    # Upgrade missing or legacy device keys to 256-bit keys.
    key = data.get("device_key", "")

    if not isinstance(key, str) or not re.fullmatch(r"[a-f0-9]{64}", key):
        data["device_key"] = secrets.token_hex(32)

    data.setdefault("name", "")
    data.setdefault("monitoring_enabled", False)

    # Write atomically and restrict file permissions.
    temp_identity = IDENTITY.with_suffix(".tmp")
    temp_identity.write_text(json.dumps(data))

    try:
        temp_identity.chmod(0o600)
    except OSError:
        pass

    temp_identity.replace(IDENTITY)

    try:
        IDENTITY.chmod(0o600)
    except OSError:
        pass

    return data


def db():
    con = sqlite3.connect(DB)
    con.execute("PRAGMA journal_mode=WAL")

    con.execute("""
        CREATE TABLE IF NOT EXISTS observations(
            id INTEGER PRIMARY KEY,
            host TEXT,
            path_template TEXT,
            status INTEGER,
            observed_at INTEGER
        )
    """)

    con.commit()

    try:
        DB.chmod(0o600)
    except OSError:
        pass

    return con


def safe_host(value):
    value = str(value).lower().strip().rstrip(".")

    if len(value) > 253 or not re.fullmatch(r"[a-z0-9.-]+", value):
        return ""

    if ".." in value or value.startswith(".") or value.endswith("."):
        return ""

    return value


def safe_path(value):
    # Keep route shape while replacing arbitrary user/content identifiers.
    parts = [p for p in str(value).split("/") if p][:20]
    safe = []

    for part in parts:
        if re.fullmatch(
            r"(api|v[0-9]+|users|user|account|accounts|products|product|"
            r"items|item|search|login|logout|settings|dashboard|home|"
            r"about|help|static|assets|images|docs|health|status|posts|"
            r"post|comments|orders|order|cart|checkout)",
            part,
            re.I,
        ):
            safe.append(part.lower())

        elif re.fullmatch(
            r"[a-z0-9_-]{1,20}\.[a-z0-9]{1,5}",
            part,
            re.I,
        ):
            safe.append(":file")

        else:
            safe.append(":segment")

    return ("/" + "/".join(safe))[:200] or "/"


async def enroll(request):
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "invalid JSON"}, status=400)

    name = str(body.get("name", "")).strip()[:60]

    if not name:
        return web.json_response({"error": "name required"}, status=400)

    ident = identity()
    ident["name"] = name
    ident["monitoring_enabled"] = False

    identity_write(ident)

    return web.json_response({
        "device_id": ident["device_id"],
        "name": name,
    })


def identity_write(data):
    temp_identity = IDENTITY.with_suffix(".tmp")
    temp_identity.write_text(json.dumps(data))

    try:
        temp_identity.chmod(0o600)
    except OSError:
        pass

    temp_identity.replace(IDENTITY)


async def consent(request):
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "invalid JSON"}, status=400)

    ident = identity()

    if not ident.get("name"):
        return web.json_response({"error": "register first"}, status=403)

    ident["monitoring_enabled"] = body.get("enabled") is True
    identity_write(ident)

    return web.json_response({
        "monitoring_enabled": ident["monitoring_enabled"]
    })


async def observe(request):
    try:
        body = await request.json()
    except Exception:
        return web.json_response({"error": "invalid JSON"}, status=400)

    ident = identity()

    if not ident.get("name") or not ident.get("monitoring_enabled", False):
        return web.json_response(
            {"error": "monitoring not enabled"},
            status=403,
        )

    host = safe_host(body.get("host", ""))
    path = safe_path(body.get("path_template", "/"))

    try:
        status = int(body.get("status", -1))
    except (TypeError, ValueError):
        status = -1

    if not host or status < 100 or status > 599:
        return web.json_response(
            {"error": "invalid observation"},
            status=400,
        )

    local_prediction = None
    observation = (host, path, status, int(time.time()))

    try:
        local_prediction = await asyncio.to_thread(
            predict_ml,
            observation,
        )
    except (FileNotFoundError, RuntimeError):
        pass
    except Exception as exc:
        print(
            f"Local prediction failed: {type(exc).__name__}: {exc}"
        )

    with db() as con:
        con.execute(
            """
            INSERT INTO observations(
                host,
                path_template,
                status,
                observed_at
            )
            VALUES(?,?,?,?)
            """,
            (host, path, status, int(time.time())),
        )

        count = con.execute(
            "SELECT COUNT(*) FROM observations"
        ).fetchone()[0]

    synced = False

    if count >= 25 and count % 25 == 0:
        synced = await train_and_sync()

    ml_training = None
    federated_sync = None

    # Train local models and contribute weights every 100 opted-in observations.
    if count >= 100 and count % 100 == 0:
        try:
            with db() as con:
                rows = con.execute(
                    """
                    SELECT host, path_template, status, observed_at
                    FROM observations
                    ORDER BY id
                    """
                ).fetchall()

            ml_training = await asyncio.to_thread(
                train_ml,
                rows,
                epochs=10,
                trusted_local=True,
            )

            # Raw observations, hosts and paths are never sent to the cloud.
            try:
                federated_sync = await sync_federated(
                    rows,
                    ident["device_id"],
                    ident["device_key"],
                    CLOUD_URL,
                    epochs=3,
                )

            except Exception as exc:
                print(
                    f"Federated sync failed: {type(exc).__name__}: {exc}"
                )

                federated_sync = {
                    "accepted": False,
                    "error": type(exc).__name__,
                }

        except Exception as exc:
            print(
                f"Local ML training failed: {type(exc).__name__}: {exc}"
            )

    return web.json_response({
        "accepted": True,
        "local_observations": count,
        "sync_attempted": count >= 25 and count % 25 == 0,
        "synced": synced,
        "ml_training": ml_training,
        "federated_sync": federated_sync,
        "local_prediction": local_prediction,
    })


def train():
    with db() as con:
        rows = con.execute(
            "SELECT status,path_template FROM observations"
        ).fetchall()

    buckets = {
        "2xx": 0,
        "3xx": 0,
        "4xx": 0,
        "5xx": 0,
        "other": 0,
    }

    depths = [0, 0, 0, 0, 0]

    for status, path in rows:
        key = (
            f"{status // 100}xx"
            if status // 100 in (2, 3, 4, 5)
            else "other"
        )

        buckets[key] += 1

        depths[
            min(4, len([x for x in path.split("/") if x]))
        ] += 1

    total = max(1, len(rows))

    return {
        "status": {
            k: v / total for k, v in buckets.items()
        },
        "path_depth": {
            str(i): v / total for i, v in enumerate(depths)
        },
        "sample_count": len(rows),
    }


async def train_and_sync():
    ident = identity()

    if not ident.get("name") or not ident.get("monitoring_enabled"):
        return False

    try:
        device_key = ident.get("device_key", "")

        if not re.fullmatch(r"[a-f0-9]{64}", device_key):
            return False

        payload = {
            "device_id": ident["device_id"],
            "name": ident["name"],
            "model": train(),
        }

        # Do not upload an insufficient local sample.
        if payload["model"]["sample_count"] < 25:
            return False

        async with ClientSession() as session:
            # Register device.
            async with session.post(
                CLOUD_URL + "/api/register",
                json={
                    "device_id": ident["device_id"],
                    "device_key": device_key,
                    "name": ident["name"],
                },
                timeout=8,
            ) as registration:

                if registration.status != 200:
                    return False

            # Sign and upload local model summary.
            raw = json.dumps(
                payload,
                separators=(",", ":"),
            ).encode()

            timestamp = str(int(time.time()))
            nonce = secrets.token_hex(16)

            message = (
                timestamp.encode()
                + b"."
                + nonce.encode()
                + b"."
                + raw
            )

            signature = hmac.new(
                bytes.fromhex(device_key),
                message,
                hashlib.sha256,
            ).hexdigest()

            headers = {
                "Content-Type": "application/json",
                "X-Device-ID": ident["device_id"],
                "X-Timestamp": timestamp,
                "X-Nonce": nonce,
                "X-Signature": signature,
            }

            async with session.post(
                CLOUD_URL + "/api/update",
                data=raw,
                headers=headers,
                timeout=8,
            ) as response:

                if response.status != 200:
                    return False

            # Download aggregated global model.
            async with session.get(
                CLOUD_URL + "/api/model",
                timeout=8,
            ) as response:

                if response.status != 200:
                    return False

                global_model = await response.json()

            if (
                not isinstance(global_model, dict)
                or not isinstance(global_model.get("round"), int)
                or not isinstance(global_model.get("status"), dict)
                or not isinstance(global_model.get("path_depth"), dict)
            ):
                return False

            # Save model atomically on this device.
            temp_file = GLOBAL_MODEL.with_suffix(".tmp")

            temp_file.write_text(
                json.dumps(global_model, indent=2)
            )

            try:
                temp_file.chmod(0o600)
            except OSError:
                pass

            temp_file.replace(GLOBAL_MODEL)

            return True

    except Exception:
        return False


async def status(request):
    ident = identity()

    with db() as con:
        count = con.execute(
            "SELECT COUNT(*) FROM observations"
        ).fetchone()[0]

    return web.json_response({
        "registered": bool(ident.get("name")),
        "name": ident.get("name", ""),
        "monitoring_enabled": bool(
            ident.get("monitoring_enabled", False)
        ),
        "device_id": ident["device_id"],
        "observations": count,
        "cloud": CLOUD_URL,
    })


ALLOWED_WEB_ORIGINS = {
    "http://127.0.0.1:5173",
    "http://localhost:5173",
}


def allowed_origin(origin):
    return (
        origin in ALLOWED_WEB_ORIGINS
        or bool(
            re.fullmatch(
                r"chrome-extension://[a-p]{32}",
                origin or "",
            )
        )
    )


@web.middleware
async def cors(request, handler):
    origin = request.headers.get("Origin")

    if origin and not allowed_origin(origin):
        return web.json_response(
            {"error": "origin not allowed"},
            status=403,
        )

    if request.method == "OPTIONS":
        response = web.Response(status=204)

    else:
        if (
            origin
            and request.method in {"POST", "PUT", "PATCH", "DELETE"}
            and request.headers.get("X-Research-Agent") != "1"
        ):
            return web.json_response(
                {"error": "missing local agent request header"},
                status=403,
            )

        response = await handler(request)

    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Allow-Methods"] = (
            "GET, POST, OPTIONS"
        )
        response.headers["Access-Control-Allow-Headers"] = (
            "Content-Type, X-Research-Agent"
        )

    return response


app = web.Application(
    client_max_size=16 * 1024,
    middlewares=[cors],
)

app.router.add_post("/enroll", enroll)
app.router.add_post("/consent", consent)
app.router.add_post("/observe", observe)
app.router.add_get("/status", status)


if __name__ == "__main__":
    web.run_app(
        app,
        host="127.0.0.1",
        port=8765,
    )
