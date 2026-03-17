from __future__ import annotations

"""
core/ml_model.py – Lightweight ML classifier for vulnerability detection.

Uses a RandomForestClassifier (sklearn) trained on TF-IDF + AST features.
Persists models via joblib and writes metadata to MongoDB.
"""

import os
from datetime import datetime, timezone
from typing import Any, Optional

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from core.storage import save_model_info

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
DEFAULT_MODEL_PATH = os.path.join(
    os.path.dirname(__file__), "..", "models", "vuln_predictor.joblib"
)


# ---------------------------------------------------------------------------
# Training
# ---------------------------------------------------------------------------

def train(
    X: np.ndarray,
    y: np.ndarray,
    model_path: str = DEFAULT_MODEL_PATH,
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict[str, Any]:
    """Train a RandomForestClassifier and save it.

    Parameters
    ----------
    X : feature matrix  (n_samples × n_features)
    y : labels  (0 = benign, 1 = vulnerable)
    model_path : where to write the joblib file
    test_size : fraction held out for evaluation
    random_state : seed for reproducibility

    Returns
    -------
    dict with keys ``accuracy``, ``precision``, ``recall``, ``f1``,
    ``classification_report`` (text), and ``model_path``.
    """
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=50,
        max_depth=10,
        random_state=random_state,
        n_jobs=1,  # CPU-friendly
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)

    metrics: dict[str, Any] = {
        "accuracy": round(accuracy_score(y_test, y_pred), 4),
        "precision": round(precision_score(y_test, y_pred, zero_division=0), 4),
        "recall": round(recall_score(y_test, y_pred, zero_division=0), 4),
        "f1": round(f1_score(y_test, y_pred, zero_division=0), 4),
        "classification_report": classification_report(
            y_test, y_pred, zero_division=0
        ),
        "model_path": os.path.abspath(model_path),
        "n_train": len(X_train),
        "n_test": len(X_test),
        "n_features": X.shape[1],
    }

    # Persist model
    save_model(clf, model_path)

    # Write metadata to MongoDB
    model_info = {
        "model_type": "RandomForestClassifier",
        "n_estimators": 50,
        "max_depth": 10,
        "metrics": metrics,
        "model_path": metrics["model_path"],
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        save_model_info(model_info)
        print("[ml_model] Model metadata saved to MongoDB (veripipe.models).")
    except Exception as exc:
        print(f"[ml_model] WARNING: Could not save to MongoDB: {exc}")

    return metrics


# ---------------------------------------------------------------------------
# Save / Load
# ---------------------------------------------------------------------------

def save_model(model: Any, path: str = DEFAULT_MODEL_PATH) -> None:
    """Serialize *model* to disk via joblib."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    joblib.dump(model, path)
    print(f"[ml_model] Model saved → {os.path.abspath(path)}")


def load_model(path: str = DEFAULT_MODEL_PATH) -> RandomForestClassifier:
    """Load a previously saved model from *path*."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Model file not found: {path}")
    model = joblib.load(path)
    print(f"[ml_model] Model loaded ← {os.path.abspath(path)}")
    return model


# ---------------------------------------------------------------------------
# Prediction
# ---------------------------------------------------------------------------

def predict(
    model: RandomForestClassifier,
    X: np.ndarray,
) -> tuple[np.ndarray, np.ndarray]:
    """Return ``(labels, probabilities)`` for feature matrix *X*.

    ``labels``: 0 (benign) or 1 (vulnerable).
    ``probabilities``: probability of the *vulnerable* class.
    """
    labels = model.predict(X)
    probas = model.predict_proba(X)
    # Column index for the positive (vulnerable) class
    vuln_idx = list(model.classes_).index(1) if 1 in model.classes_ else 1
    risk_scores = probas[:, vuln_idx] if probas.shape[1] > vuln_idx else probas[:, 0]
    return labels, risk_scores
