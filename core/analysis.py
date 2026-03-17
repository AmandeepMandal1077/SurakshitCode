from __future__ import annotations

"""
core/analysis.py – Report generation (console + PNG charts).

Creates simple matplotlib bar charts summarising scan results and saves
them to the ``reports/`` directory.
"""

import os
from typing import Any

import matplotlib
matplotlib.use("Agg")  # Non-interactive backend – no GUI required
import matplotlib.pyplot as plt


def generate_report(
    scan_results: list[dict[str, Any]],
    output_dir: str = "reports",
) -> list[str]:
    """Generate PNG report charts from *scan_results*.

    Each record in *scan_results* should have at least::

        {
            "file_path": str,
            "bandit_findings": list,
            "ml_risk_score": float,
            "ml_label": int,
            "combined_flag": str,
        }

    Returns a list of saved PNG file paths.
    """
    os.makedirs(output_dir, exist_ok=True)
    saved: list[str] = []

    if not scan_results:
        print("[analysis] No scan results to report.")
        return saved

    # --- Chart 1: Bandit findings per file ---
    filenames = [os.path.basename(r["file_path"]) for r in scan_results]
    finding_counts = [len(r.get("bandit_findings", [])) for r in scan_results]

    fig, ax = plt.subplots(figsize=(max(6, len(filenames) * 0.8), 5))
    bars = ax.bar(range(len(filenames)), finding_counts, color="#e74c3c", alpha=0.85)
    ax.set_xticks(range(len(filenames)))
    ax.set_xticklabels(filenames, rotation=45, ha="right", fontsize=8)
    ax.set_ylabel("Bandit Findings")
    ax.set_title("Bandit Findings per File")
    ax.bar_label(bars, padding=2)
    fig.tight_layout()
    path1 = os.path.join(output_dir, "bandit_findings.png")
    fig.savefig(path1, dpi=120)
    plt.close(fig)
    saved.append(os.path.abspath(path1))

    # --- Chart 2: ML risk-score distribution ---
    risk_scores = [r.get("ml_risk_score", 0.0) for r in scan_results]

    fig, ax = plt.subplots(figsize=(max(6, len(filenames) * 0.8), 5))
    colors = ["#e74c3c" if s >= 0.5 else "#2ecc71" for s in risk_scores]
    bars = ax.bar(range(len(filenames)), risk_scores, color=colors, alpha=0.85)
    ax.set_xticks(range(len(filenames)))
    ax.set_xticklabels(filenames, rotation=45, ha="right", fontsize=8)
    ax.set_ylabel("ML Risk Score")
    ax.set_title("ML Vulnerability Risk Score per File")
    ax.set_ylim(0, 1.05)
    ax.axhline(y=0.5, color="gray", linestyle="--", linewidth=0.8, label="Threshold")
    ax.legend(fontsize=8)
    ax.bar_label(bars, fmt="%.2f", padding=2, fontsize=7)
    fig.tight_layout()
    path2 = os.path.join(output_dir, "ml_risk_scores.png")
    fig.savefig(path2, dpi=120)
    plt.close(fig)
    saved.append(os.path.abspath(path2))

    # --- Chart 3: Combined flags summary ---
    flag_counts: dict[str, int] = {}
    for r in scan_results:
        flag = r.get("combined_flag", "UNKNOWN")
        flag_counts[flag] = flag_counts.get(flag, 0) + 1

    fig, ax = plt.subplots(figsize=(6, 4))
    labels = list(flag_counts.keys())
    values = list(flag_counts.values())
    color_map = {"SAFE": "#2ecc71", "SUSPICIOUS": "#f39c12", "VULNERABLE": "#e74c3c"}
    bar_colors = [color_map.get(l, "#95a5a6") for l in labels]
    bars = ax.bar(labels, values, color=bar_colors, alpha=0.85)
    ax.set_ylabel("File Count")
    ax.set_title("Combined Security Assessment")
    ax.bar_label(bars, padding=2)
    fig.tight_layout()
    path3 = os.path.join(output_dir, "combined_assessment.png")
    fig.savefig(path3, dpi=120)
    plt.close(fig)
    saved.append(os.path.abspath(path3))

    for p in saved:
        print(f"[analysis] Report saved → {p}")

    return saved
