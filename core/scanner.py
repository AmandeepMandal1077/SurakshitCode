from __future__ import annotations

"""
core/scanner.py – Bandit integration for static security analysis.

Runs ``bandit -r <path> -f json`` via subprocess, parses the JSON output,
and returns structured findings grouped by file.
"""

import json
import os
import subprocess
import sys
from typing import Any


def run_bandit(path: str) -> dict[str, list[dict[str, Any]]]:
    """Run Bandit on *path* and return findings grouped by file.

    Returns a dict mapping each file path to a list of finding dicts::

        {
            "path/to/file.py": [
                {
                    "file": "path/to/file.py",
                    "line_number": 10,
                    "issue_text": "Use of eval detected.",
                    "severity": "HIGH",
                    "confidence": "HIGH",
                },
                ...
            ],
        }

    If Bandit is not installed or the scan fails, an empty dict is returned.
    """
    path = os.path.abspath(path)
    cmd = ["bandit", "-r", path, "-f", "json"]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,
        )
        # Bandit returns exit code 1 when it finds issues — that's normal
        output = result.stdout
        if not output and result.stderr:
            output = result.stderr
        return parse_bandit_output(output)
    except FileNotFoundError:
        print(
            "[scanner] ERROR: 'bandit' not found on PATH. "
            "Install with: pip install bandit",
            file=sys.stderr,
        )
        return {}
    except subprocess.TimeoutExpired:
        print("[scanner] ERROR: Bandit scan timed out.", file=sys.stderr)
        return {}
    except Exception as exc:
        print(f"[scanner] ERROR: {exc}", file=sys.stderr)
        return {}


def parse_bandit_output(raw_json: str) -> dict[str, list[dict[str, Any]]]:
    """Parse raw Bandit JSON output into a grouped-by-file dict.

    Handles Bandit's ``results`` array and edge cases (empty output,
    invalid JSON).
    """
    if not raw_json or not raw_json.strip():
        return {}

    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        print("[scanner] WARNING: Could not parse Bandit JSON.", file=sys.stderr)
        return {}

    results = data.get("results", [])
    grouped: dict[str, list[dict[str, Any]]] = {}

    for item in results:
        file_path = item.get("filename", "unknown")
        finding = {
            "file": file_path,
            "line_number": item.get("line_number", 0),
            "issue_text": item.get("issue_text", ""),
            "severity": item.get("issue_severity", "UNDEFINED"),
            "confidence": item.get("issue_confidence", "UNDEFINED"),
        }
        grouped.setdefault(file_path, []).append(finding)

    return grouped


def get_bandit_feature_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    """Derive aggregate feature counts from a list of Bandit findings.

    Returns::

        {
            "number_of_issues": int,
            "high_severity_count": int,
            "medium_count": int,
            "low_count": int,
        }
    """
    counts = {
        "number_of_issues": len(findings),
        "high_severity_count": 0,
        "medium_count": 0,
        "low_count": 0,
    }
    for f in findings:
        sev = f.get("severity", "").upper()
        if sev == "HIGH":
            counts["high_severity_count"] += 1
        elif sev == "MEDIUM":
            counts["medium_count"] += 1
        elif sev == "LOW":
            counts["low_count"] += 1
    return counts
