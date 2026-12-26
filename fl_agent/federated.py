"""Local TensorFlow client for federated autoencoder training."""

import asyncio
import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path

import numpy as np
import tensorflow as tf
from aiohttp import ClientSession

try:
    from .ml_detector import extract_features
except ImportError:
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
        X,
        X,
        epochs=epochs,
        batch_size=min(32, len(X)),
        shuffle=True,
        verbose=0,
    )

    return [weight.tolist() for weight in model.get_weights()]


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


def save_global_model(model):
    """Atomically persist validated cloud-aggregated weights."""
    weights = validate_weights(model.get("weights"))

    saved = {
        "model_version": model["model_version"],
        "round": model["round"],
        "samples": model["samples"],
        "weights": [weight.tolist() for weight in weights],
        "updated_at": int(time.time()),
    }

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    try:
        MODEL_DIR.chmod(0o700)
    except OSError:
        pass

    temporary = GLOBAL_WEIGHTS.with_suffix(".tmp")
    temporary.write_text(json.dumps(saved, allow_nan=False))

    try:
        temporary.chmod(0o600)
    except OSError:
        pass

    temporary.replace(GLOBAL_WEIGHTS)

    return saved


async def download_global_model(session, base_url):
    async with session.get(
        base_url + "/api/fl/model",
        timeout=45,
    ) as response:
        if response.status != 200:
            raise RuntimeError(
                f"Global model download HTTP {response.status}"
            )

        model = await response.json()

    if model.get("model_version") != MODEL_VERSION:
        raise RuntimeError("Cloud model version mismatch")

    if not isinstance(model.get("round"), int) or model["round"] < 0:
        raise RuntimeError("Invalid cloud model round")

    if model["round"] == 0 and model.get("weights") is None:
        return model

    validate_weights(model.get("weights"))
    return model


async def sync_federated(
    rows,
    device_id,
    device_key,
    cloud_url,
    epochs=3,
):
    if len(rows) < 100:
        return {
            "accepted": False,
            "reason": "insufficient observations",
        }

    if len(rows) > 100000:
        raise ValueError("Maximum federated sample count is 100000")

    base_url = cloud_url.rstrip("/")

    async with ClientSession() as session:
        # 1. Download the latest global model.
        current = await download_global_model(session, base_url)
        base_round = current["round"]
        global_weights = current.get("weights")

        # 2. Train locally, starting from global weights.
        local_weights = await asyncio.to_thread(
            train_local,
            rows,
            global_weights,
            epochs,
        )

        # 3. Submit only the local model update.
        payload = {
            "device_id": device_id,
            "model_version": MODEL_VERSION,
            "base_round": base_round,
            "sample_count": len(rows),
            "weights": local_weights,
        }

        raw = json.dumps(
            payload,
            separators=(",", ":"),
            allow_nan=False,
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

        # 4. Download the newly aggregated cloud model.
        aggregated = await download_global_model(session, base_url)

        if aggregated["round"] < result["round"]:
            raise RuntimeError("Cloud returned an older global model")

        # 5. Save the actual aggregated weights locally.
        save_global_model(aggregated)

    return {
        **result,
        "global_model_round": aggregated["round"],
        "global_samples": aggregated["samples"],
        "global_weights_saved": True,
    }
