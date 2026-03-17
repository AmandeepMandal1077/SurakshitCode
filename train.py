from __future__ import annotations

"""
train.py – Training entrypoint for the VeriPipe vulnerability classifier.

Auto-prepares a dataset by combining:
  - A small subset of CodeSearchNet Python (HuggingFace ``datasets``) → benign
  - All files from ``datasets/seed_insecure/`` → vulnerable

Extracts features, trains a RandomForest, saves to ``models/vuln_predictor.joblib``,
and writes metadata to MongoDB.
"""

import glob
import os
import sys

import joblib

import numpy as np

from core.feature_extractor import (
    AST_FEATURE_NAMES,
    build_tfidf_vectorizer,
    build_feature_vector,
    tokenize_code,
    extract_ast_features,
)
from core.ml_model import train as train_model

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
SEED_DIR = os.path.join(os.path.dirname(__file__), "datasets", "seed_insecure")
MODEL_PATH = os.path.join(os.path.dirname(__file__), "models", "vuln_predictor.joblib")
TFIDF_PATH = os.path.join(os.path.dirname(__file__), "models", "tfidf_vectorizer.joblib")
BENIGN_SAMPLE_COUNT = 200  # How many CodeSearchNet samples to use


# ---------------------------------------------------------------------------
# Data loaders
# ---------------------------------------------------------------------------

def _load_seed_insecure() -> list[str]:
    """Load all .py files in datasets/seed_insecure/."""
    files = glob.glob(os.path.join(SEED_DIR, "*.py"))
    sources = []
    for f in sorted(files):
        with open(f, "r", encoding="utf-8", errors="replace") as fh:
            src = fh.read()
            if src.strip():
                sources.append(src)
    print(f"[train] Loaded {len(sources)} vulnerable samples from seed_insecure/")
    return sources


def _load_codesearchnet_benign(n: int = BENIGN_SAMPLE_COUNT) -> list[str]:
    """Load a small slice of CodeSearchNet Python from HuggingFace.

    Falls back to synthetic benign samples if the download fails.
    """
    try:
        from datasets import load_dataset

        print("[train] Downloading CodeSearchNet Python subset (this may take a moment) …")
        ds = load_dataset(
            "code_search_net",
            "python",
            split=f"train[:{n}]",
            trust_remote_code=True,
        )
        sources = [row["func_code_string"] for row in ds if row.get("func_code_string")]
        print(f"[train] Loaded {len(sources)} benign samples from CodeSearchNet.")
        return sources[:n]
    except Exception as exc:
        print(f"[train] WARNING: Could not load CodeSearchNet: {exc}")
        print("[train] Falling back to synthetic benign samples.")
        return _synthetic_benign(n)


def _synthetic_benign(n: int = 200) -> list[str]:
    """Generate realistic, safe Python snippets as stand-in benign samples."""
    templates = [
        "def add(a, b):\n    return a + b\n",
        "def greet(name):\n    return f'Hello, {name}!'\n",
        "class Counter:\n    def __init__(self):\n        self.count = 0\n    def inc(self):\n        self.count += 1\n",
        "def fibonacci(n):\n    a, b = 0, 1\n    for _ in range(n):\n        a, b = b, a + b\n    return a\n",
        "def is_palindrome(s):\n    return s == s[::-1]\n",
        "import math\ndef circle_area(r):\n    return math.pi * r ** 2\n",
        "def flatten(lst):\n    return [item for sub in lst for item in sub]\n",
        "def factorial(n):\n    if n <= 1:\n        return 1\n    return n * factorial(n - 1)\n",
        "def merge_dicts(a, b):\n    result = {**a, **b}\n    return result\n",
        "def read_lines(path):\n    with open(path) as f:\n        return f.readlines()\n",
        # More varied benign patterns to avoid trivial separation
        "import json\ndef load_json(path):\n    with open(path, 'r') as f:\n        return json.load(f)\n",
        "import os\ndef list_files(directory):\n    return [f for f in os.listdir(directory) if os.path.isfile(os.path.join(directory, f))]\n",
        "import re\ndef extract_emails(text):\n    pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}'\n    return re.findall(pattern, text)\n",
        "import hashlib\ndef sha256_hash(data):\n    return hashlib.sha256(data.encode()).hexdigest()\n",
        "import csv\ndef read_csv(path):\n    with open(path, newline='') as f:\n        reader = csv.DictReader(f)\n        return list(reader)\n",
        "import subprocess\ndef get_git_hash():\n    result = subprocess.run(['git', 'rev-parse', 'HEAD'], capture_output=True, text=True)\n    return result.stdout.strip()\n",
        "import sqlite3\ndef safe_query(db, user_id):\n    conn = sqlite3.connect(db)\n    cur = conn.cursor()\n    cur.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n    return cur.fetchone()\n",
        "import logging\nlogger = logging.getLogger(__name__)\ndef process(data):\n    logger.info('Processing %d items', len(data))\n    return [d.strip() for d in data]\n",
        "from collections import defaultdict\ndef word_count(text):\n    counts = defaultdict(int)\n    for word in text.split():\n        counts[word] += 1\n    return dict(counts)\n",
        "import sys\nimport argparse\ndef parse_args():\n    parser = argparse.ArgumentParser()\n    parser.add_argument('--verbose', action='store_true')\n    return parser.parse_args()\n",
    ]
    samples = []
    for i in range(n):
        base = templates[i % len(templates)]
        # Add minor variation to avoid identical samples
        samples.append(f"# module sample_{i}\n{base}")
    print(f"[train] Generated {len(samples)} synthetic benign samples.")
    return samples


# ---------------------------------------------------------------------------
# Main training flow
# ---------------------------------------------------------------------------

def run_training() -> None:
    """Prepare dataset, extract features, train model, and save."""
    print("\n" + "=" * 60)
    print("  VeriPipe – Model Training")
    print("=" * 60 + "\n")

    # 1. Load data
    vuln_samples = _load_seed_insecure()
    benign_samples = _load_codesearchnet_benign(BENIGN_SAMPLE_COUNT)

    if not vuln_samples:
        print("[train] ERROR: No vulnerable samples found. Aborting.", file=sys.stderr)
        sys.exit(1)

    all_sources = benign_samples + vuln_samples
    labels = [0] * len(benign_samples) + [1] * len(vuln_samples)

    print(f"\n[train] Dataset: {len(benign_samples)} benign + {len(vuln_samples)} vulnerable"
          f" = {len(all_sources)} total\n")

    # 2. Build TF-IDF vectorizer
    print("[train] Fitting TF-IDF vectorizer …")
    tfidf_vec = build_tfidf_vectorizer(all_sources, max_features=200)

    # Save vectorizer so scan can reuse it
    os.makedirs(os.path.dirname(os.path.abspath(TFIDF_PATH)), exist_ok=True)
    joblib.dump(tfidf_vec, TFIDF_PATH)
    print(f"[train] TF-IDF vectorizer saved → {os.path.abspath(TFIDF_PATH)}")

    # 3. Build feature matrix
    print("[train] Extracting features …")
    feature_list = []
    for src in all_sources:
        fv = build_feature_vector(src, tfidf_vec)
        feature_list.append(fv)

    X = np.array(feature_list)
    y = np.array(labels)
    print(f"[train] Feature matrix shape: {X.shape}")

    # 4. Train
    print("[train] Training RandomForestClassifier …")
    metrics = train_model(X, y, model_path=MODEL_PATH)

    # 5. Report
    print(f"\n{'='*60}")
    print("  Training Results")
    print(f"{'='*60}")
    print(f"  Accuracy  : {metrics['accuracy']}")
    print(f"  Precision : {metrics['precision']}")
    print(f"  Recall    : {metrics['recall']}")
    print(f"  F1 Score  : {metrics['f1']}")
    print(f"  Model     : {metrics['model_path']}")
    print(f"{'='*60}")
    print(f"\n{metrics['classification_report']}")
    print("[train] Done.\n")


if __name__ == "__main__":
    run_training()
