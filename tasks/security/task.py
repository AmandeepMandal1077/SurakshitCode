from __future__ import annotations

"""
tasks/security/task.py – Security evaluation orchestrator.

For each ``.py`` file in a project directory:
1. Run Bandit static analysis
2. Run ML vulnerability prediction (using saved TF-IDF vectorizer from training)
3. Combine results into a structured record
4. Persist to MongoDB ``veripipe.scans``
5. Print a console summary and generate PNG charts
"""

import os
from datetime import datetime, timezone
from typing import Any

import joblib
import numpy as np

from core.scanner import run_bandit, get_bandit_feature_counts
from core.feature_extractor import build_feature_vector
from core.ml_model import load_model, predict, DEFAULT_MODEL_PATH
from core.storage import save_scan
from core.analysis import generate_report

# Path to the TF-IDF vectorizer saved during training
TFIDF_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "models", "tfidf_vectorizer.joblib")


def _collect_py_files(project_path: str) -> list[str]:
    """Recursively find all .py files under *project_path*."""
    py_files = []
    for root, _dirs, files in os.walk(project_path):
        for fname in sorted(files):
            if fname.endswith(".py"):
                py_files.append(os.path.join(root, fname))
    return py_files


def _combined_flag(bandit_count: int, ml_label: int, ml_risk: float) -> str:
    """Derive a combined flag from Bandit and ML results.

    - VULNERABLE: Bandit found issues AND ML says vulnerable
    - SUSPICIOUS: Either Bandit or ML flagged the file
    - SAFE: Neither flagged the file
    """
    if bandit_count > 0 and ml_label == 1:
        return "VULNERABLE"
    if bandit_count > 0 or ml_label == 1 or ml_risk >= 0.5:
        return "SUSPICIOUS"
    return "SAFE"


def run(
    project_path: str,
    model_path: str = DEFAULT_MODEL_PATH,
    reports_dir: str = "reports",
) -> list[dict[str, Any]]:
    """Run a full security evaluation on all .py files under *project_path*.

    Returns the list of scan-result dicts.
    """
    project_path = os.path.abspath(project_path)
    project_name = os.path.basename(project_path)
    py_files = _collect_py_files(project_path)

    if not py_files:
        print(f"[security] No .py files found in {project_path}")
        return []

    print(f"\n{'='*60}")
    print(f"  Security Scan: {project_name}")
    print(f"  Files found  : {len(py_files)}")
    print(f"{'='*60}\n")

    # --- Run Bandit on the entire project ---
    print("  Running Bandit on project …")
    bandit_findings_map = run_bandit(project_path)

    # --- Load ML model + TF-IDF vectorizer ---
    model = None
    tfidf_vec = None
    try:
        model = load_model(model_path)
    except FileNotFoundError:
        print("[security] WARNING: No trained model found. Run 'python main.py train' first.")
        print("[security] Continuing with Bandit-only analysis.\n")

    if model is not None:
        tfidf_path = os.path.abspath(TFIDF_PATH)
        if os.path.isfile(tfidf_path):
            tfidf_vec = joblib.load(tfidf_path)
            print(f"[security] TF-IDF vectorizer loaded ← {tfidf_path}")
        else:
            print("[security] WARNING: TF-IDF vectorizer not found. ML predictions disabled.")
            print("[security] Re-run 'python main.py train' to regenerate.\n")
            model = None

    # --- Read source files ---
    sources = []
    for fpath in py_files:
        try:
            with open(fpath, "r", encoding="utf-8", errors="replace") as f:
                sources.append(f.read())
        except Exception:
            sources.append("")

    # --- Process each file ---
    results: list[dict[str, Any]] = []

    for idx, fpath in enumerate(py_files):
        fname = os.path.relpath(fpath, project_path)
        print(f"  [{idx+1}/{len(py_files)}] Scanning: {fname}")

        # Bandit findings for this file
        file_findings = bandit_findings_map.get(fpath, [])
        # Also check with normalized paths
        if not file_findings:
            for key, val in bandit_findings_map.items():
                if os.path.abspath(key) == os.path.abspath(fpath):
                    file_findings = val
                    break

        bandit_counts = get_bandit_feature_counts(file_findings)

        # ML prediction
        ml_label = 0
        ml_risk = 0.0
        if model is not None and tfidf_vec is not None:
            try:
                source = sources[idx]
                fv = build_feature_vector(source, tfidf_vec, bandit_counts=bandit_counts)
                labels, scores = predict(model, fv.reshape(1, -1))
                ml_label = int(labels[0])
                ml_risk = float(scores[0])
            except Exception as exc:
                print(f"    [ML] Prediction error: {exc}")

        flag = _combined_flag(len(file_findings), ml_label, ml_risk)

        record = {
            "project_name": project_name,
            "file_path": fpath,
            "bandit_findings": file_findings,
            "bandit_counts": bandit_counts,
            "ml_risk_score": round(ml_risk, 4),
            "ml_label": ml_label,
            "combined_flag": flag,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        # Persist to MongoDB
        try:
            save_scan(record)
        except Exception as exc:
            print(f"    [DB] Could not save scan: {exc}")

        results.append(record)

        # Console per-file status
        b_count = len(file_findings)
        print(f"         Bandit: {b_count} finding(s)  |  ML: {ml_risk:.2f} ({flag})")

    # --- Console summary ---
    print(f"\n{'='*60}")
    print("  SUMMARY")
    print(f"{'='*60}")
    vuln   = sum(1 for r in results if r["combined_flag"] == "VULNERABLE")
    susp   = sum(1 for r in results if r["combined_flag"] == "SUSPICIOUS")
    safe   = sum(1 for r in results if r["combined_flag"] == "SAFE")
    print(f"  VULNERABLE : {vuln}")
    print(f"  SUSPICIOUS : {susp}")
    print(f"  SAFE       : {safe}")
    print(f"  TOTAL      : {len(results)}")
    print(f"{'='*60}\n")

    # --- Generate reports ---
    saved_charts = generate_report(results, output_dir=reports_dir)
    if saved_charts:
        print("  PNG reports saved:")
        for p in saved_charts:
            print(f"    → {p}")
    print()

    return results
