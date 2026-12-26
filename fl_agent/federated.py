"""Local TensorFlow client for federated autoencoder training."""

import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path

import numpy as np
import tensorflow as tf
from aiohttp import ClientSession

from ml_detector import extract_features

MODEL_VERSION = 1
INITIAL_SEED = 20261226

MODEL_DIR = Path.home() / ".web-app-fuzzer" / "models"
GLOBAL_WEIGHTS = MODEL_DIR / "federated_global.json"

WEIGHT_SHAPES = [
    (8, 16), (16,),
    (16, 4), (4,),
    (4, 16), (16,),
    (16, 8), (8,),
]


def build_model():
    tf.keras.utils.set_random_seed(INITIAL_SEED)

    inputs = tf.keras.Input(shape=(8,))
    x = tf.keras.layers.Dense(16, activation="relu")(inputs)
    x = tf.keras.layers.Dense(4, activation="relu")(x)
    x = tf.keras.layers.Dense(16, activation="relu")(x)
    outputs = tf.keras.layers.Dense(8)(x)

    model = tf.keras.Model(inputs, outputs)
    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=0.001),
        loss="mse",
    )
    return model


def validate_weights(weights):
    if not isinstance(weights, list) or len(weights) != len(WEIGHT_SHAPES):
        raise ValueError("Invalid global model tensor count")

    result = []
    for values, shape in zip(weights, WEIGHT_SHAPES):
        array = np.asarray(values, dtype=np.float32)
        if array.shape != shape or not np.isfinite(array).all():
            raise ValueError("Invalid global model tensor")
        if np.max(np.abs(array)) > 1000:
            raise ValueError("Global model weight outside allowed bounds")
        result.append(array)

    return result


def train_local(rows, global_weights=None, epochs=3):
    if len(rows) < 100:
        raise ValueError("At least 100 observations required")

    X = extract_features(rows)

    if X.shape != (len(rows), 8) or not np.isfinite(X).all():
        raise ValueError("Invalid local training features")

    model = build_model()

    if global_weights is not None:
        model.set_weights(validate_weights(global_weights))

    model.fit(
        X, X,
        epochs=epochs,
        batch_size=min(32, len(X)),
        shuffle=True,
        verbose=0,
    )

    return [w.tolist() for w in model.get_weights()]


def make_headers(device_id, device_key, raw):
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)

    message = timestamp.encode() + b"." + nonce.encode() + b"." + raw
    signature = hmac.new(
        bytes.fromhex(device_key),
        message,
        hashlib.sha256,
    ).hexdigest()

    return {
        "Content-Type": "application/json",
        "X-Device-ID": device_id,
        "X-Timestamp": timestamp,
        "X-Nonce": nonce,
        "X-Signature": signature,
    }


async def sync_federated(rows, device_id, device_key, cloud_url, epochs=3):
    if len(rows) < 100:
        return {"accepted": False, "reason": "insufficient observations"}

    base_url = cloud_url.rstrip("/")

    async with ClientSession() as session:
        async with session.get(
            base_url + "/api/fl/model",
            timeout=45,
        ) as response:
            if response.status != 200:
                raise RuntimeError(f"Model download HTTP {response.status}")
            current = await response.json()

        if current.get("model_version") != MODEL_VERSION:
            raise RuntimeError("Cloud model version mismatch")

        base_round = current["round"]

        # At round zero, all participants independently construct
        # the same seeded initial architecture.
        global_weights = current.get("weights")

        weights = await __import__("asyncio").to_thread(
            train_local, rows, global_weights, epochs
        )

        payload = {
            "device_id": device_id,
            "model_version": MODEL_VERSION,
            "base_round": base_round,
            "sample_count": len(rows),
            "weights": weights,
        }

        raw = json.dumps(
            payload, separators=(",", ":"), allow_nan=False
        ).encode()

        async with session.post(
            base_url + "/api/fl/update",
            data=raw,
            headers=make_headers(device_id, device_key, raw),
            timeout=45,
        ) as response:
            result = await response.json()
            if response.status != 200:
                raise RuntimeError(
                    f"Federated update HTTP {response.status}: {result}"
                )

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    saved = {
        "model_version": MODEL_VERSION,
        "round": result["round"],
        "sample_count": len(rows),
        "weights": weights,
        "updated_at": int(time.time()),
    }

    temporary = GLOBAL_WEIGHTS.with_suffix(".tmp")
    temporary.write_text(json.dumps(saved))
    try:
        temporary.chmod(0o600)
    except OSError:
        pass
    temporary.replace(GLOBAL_WEIGHTS)

    return result
