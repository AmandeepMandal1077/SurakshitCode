"""
tests/test_ml_model.py – Unit tests for core/ml_model.py (save, load, predict).
"""

import os
import tempfile

import numpy as np
import pytest
from sklearn.ensemble import RandomForestClassifier

from core.ml_model import save_model, load_model, predict


class TestSaveAndLoad:
    def test_save_and_load_roundtrip(self):
        """Train a tiny model, save, load, and verify it works."""
        # Create a simple model
        clf = RandomForestClassifier(n_estimators=5, random_state=42)
        X = np.array([[1, 0], [0, 1], [1, 1], [0, 0]])
        y = np.array([1, 0, 1, 0])
        clf.fit(X, y)

        # Save to temp file
        with tempfile.NamedTemporaryFile(suffix=".joblib", delete=False) as f:
            tmp_path = f.name

        try:
            save_model(clf, tmp_path)
            assert os.path.isfile(tmp_path)

            loaded = load_model(tmp_path)
            assert isinstance(loaded, RandomForestClassifier)

            # Predictions should be identical
            orig_pred = clf.predict(X)
            loaded_pred = loaded.predict(X)
            np.testing.assert_array_equal(orig_pred, loaded_pred)
        finally:
            os.unlink(tmp_path)

    def test_load_nonexistent_raises(self):
        with pytest.raises(FileNotFoundError):
            load_model("/nonexistent/path/model.joblib")


class TestPredict:
    def test_predict_returns_labels_and_scores(self):
        clf = RandomForestClassifier(n_estimators=5, random_state=42)
        X_train = np.array([[1, 0], [0, 1], [1, 1], [0, 0], [2, 0], [0, 2]])
        y_train = np.array([1, 0, 1, 0, 1, 0])
        clf.fit(X_train, y_train)

        X_test = np.array([[1, 0], [0, 1]])
        labels, scores = predict(clf, X_test)

        assert len(labels) == 2
        assert len(scores) == 2
        assert all(l in (0, 1) for l in labels)
        assert all(0.0 <= s <= 1.0 for s in scores)

    def test_predict_single_sample(self):
        clf = RandomForestClassifier(n_estimators=5, random_state=42)
        X_train = np.array([[1, 0], [0, 1], [1, 1], [0, 0]])
        y_train = np.array([1, 0, 1, 0])
        clf.fit(X_train, y_train)

        labels, scores = predict(clf, np.array([[1, 0]]))
        assert labels.shape == (1,)
        assert scores.shape == (1,)
