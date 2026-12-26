"""Local CPU-based anomaly detection for Web App Fuzzer."""

from pathlib import Path
from datetime import datetime
import math
import json

import joblib
import numpy as np
import tensorflow as tf
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

MODEL_DIR = Path.home() / ".web-app-fuzzer" / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

FEATURE_COUNT = 8
MIN_TRAINING_SAMPLES = 100


def extract_features(rows):
    features = []

    for host, path, status, observed_at in rows:
        status = int(status)

        status_features = [
            float(200 <= status < 300),
            float(300 <= status < 400),
            float(400 <= status < 500),
            float(500 <= status < 600),
            float(not (200 <= status < 600)),
        ]

        depth = min(str(path).strip("/").count("/") + (
            1 if str(path).strip("/") else 0
        ), 10) / 10.0

        dt = datetime.fromtimestamp(int(observed_at))
        seconds = dt.hour * 3600 + dt.minute * 60 + dt.second
        angle = 2 * math.pi * seconds / 86400

        features.append(
            status_features + [depth, math.sin(angle), math.cos(angle)]
        )

    return np.asarray(features, dtype=np.float32)


def build_autoencoder():
    inputs = tf.keras.Input(shape=(FEATURE_COUNT,))
    x = tf.keras.layers.Dense(16, activation="relu")(inputs)
    x = tf.keras.layers.Dense(4, activation="relu")(x)
    x = tf.keras.layers.Dense(16, activation="relu")(x)
    outputs = tf.keras.layers.Dense(FEATURE_COUNT)(x)

    model = tf.keras.Model(inputs, outputs)
    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=0.001),
        loss="mse",
    )
    return model


def train(rows, epochs=20, trusted_local=False):
    if len(rows) < MIN_TRAINING_SAMPLES:
        raise ValueError(
            f"Need at least {MIN_TRAINING_SAMPLES} observations; got {len(rows)}."
        )

    X = extract_features(rows)

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    isolation_forest = IsolationForest(
        n_estimators=100,
        contamination="auto",
        random_state=42,
        n_jobs=1,
    )
    isolation_forest.fit(X_scaled)

    tf.keras.utils.set_random_seed(42)
    autoencoder = build_autoencoder()
    autoencoder.fit(
        X_scaled,
        X_scaled,
        epochs=epochs,
        batch_size=min(32, len(X_scaled)),
        shuffle=True,
        verbose=0,
    )

    reconstructed = autoencoder.predict(X_scaled, verbose=0)
    errors = np.mean(np.square(X_scaled - reconstructed), axis=1)
    threshold = float(np.percentile(errors, 95))

    joblib.dump(
        {
            "scaler": scaler,
            "detector": isolation_forest,
            "feature_count": FEATURE_COUNT,
        },
        MODEL_DIR / "isolation_forest.joblib",
    )
    autoencoder.save(MODEL_DIR / "normal_autoencoder.keras")
    np.savez(
        MODEL_DIR / "autoencoder_threshold.npz",
        threshold=threshold,
    )

    (MODEL_DIR / "training_metadata.json").write_text(json.dumps({
        "trusted_local": bool(trusted_local),
        "sample_count": len(rows),
        "trained_at": int(__import__("time").time()),
        "feature_count": FEATURE_COUNT,
    }))

    return {
        "samples": len(rows),
        "features": FEATURE_COUNT,
        "epochs": epochs,
        "autoencoder_threshold": threshold,
        "models_saved": 3,
    }


_MODEL_CACHE = None
_MODEL_CACHE_STAMP = None


def predict(row):
    detector_path = MODEL_DIR / "isolation_forest.joblib"
    autoencoder_path = MODEL_DIR / "normal_autoencoder.keras"
    threshold_path = MODEL_DIR / "autoencoder_threshold.npz"

    if not all(p.exists() for p in (
        detector_path, autoencoder_path, threshold_path
    )):
        raise FileNotFoundError("Train the detector before making predictions.")

    global _MODEL_CACHE, _MODEL_CACHE_STAMP

    metadata_path = MODEL_DIR / "training_metadata.json"
    if not metadata_path.exists():
        raise RuntimeError("No locally trained participant model is available.")

    metadata = json.loads(metadata_path.read_text())
    if metadata.get("trusted_local") is not True:
        raise RuntimeError("Synthetic/untrusted model cannot score participant observations.")

    stamp = (
        detector_path.stat().st_mtime_ns,
        autoencoder_path.stat().st_mtime_ns,
        threshold_path.stat().st_mtime_ns,
    )

    if _MODEL_CACHE is None or stamp != _MODEL_CACHE_STAMP:
        saved = joblib.load(detector_path)
        model = tf.keras.models.load_model(autoencoder_path)
        threshold = float(np.load(threshold_path)["threshold"])
        _MODEL_CACHE = (saved, model, threshold)
        _MODEL_CACHE_STAMP = stamp

    saved, model, threshold = _MODEL_CACHE

    X = extract_features([row])
    X_scaled = saved["scaler"].transform(X)

    isolation_score = float(saved["detector"].decision_function(X_scaled)[0])
    isolation_anomaly = bool(saved["detector"].predict(X_scaled)[0] == -1)

    reconstructed = model.predict(X_scaled, verbose=0)
    reconstruction_error = float(
        np.mean(np.square(X_scaled - reconstructed))
    )
    autoencoder_anomaly = reconstruction_error > threshold

    return {
        "isolation_forest_anomaly": isolation_anomaly,
        "isolation_forest_score": isolation_score,
        "autoencoder_anomaly": bool(autoencoder_anomaly),
        "reconstruction_error": reconstruction_error,
        "threshold": threshold,
    }
