from __future__ import annotations

"""
core/feature_extractor.py – Feature extraction for ML-based vulnerability detection.

Provides:
- Simple regex-based code tokenization
- AST-based feature counts (dangerous calls: eval, exec, os.system, subprocess,
  pickle, sqlite %-formatting)
- Bandit-based aggregate features (issue counts by severity)
- TF-IDF + AST + Bandit combined feature vector builder
"""

import ast
import re
from typing import Optional

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

# ---------------------------------------------------------------------------
# Tokenizer
# ---------------------------------------------------------------------------

# Pattern that splits on whitespace, punctuation, and operators while keeping
# identifiers, keywords, and string literals as tokens.
_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[^\s]")


def tokenize_code(source: str) -> list[str]:
    """Tokenize Python *source* into a flat list of string tokens."""
    return _TOKEN_RE.findall(source)


# ---------------------------------------------------------------------------
# AST Features
# ---------------------------------------------------------------------------

# Dangerous names / patterns we count in the AST
_DANGEROUS_CALLS = {
    "eval": 0,
    "exec": 0,
    "os.system": 0,
    "subprocess.call": 0,
    "subprocess.run": 0,
    "subprocess.Popen": 0,
    "pickle.loads": 0,
    "pickle.load": 0,
}

_SQLITE_PCT_RE = re.compile(r"""['"].*%[sd].*['"]""")


class _CallCounter(ast.NodeVisitor):
    """Walk the AST and count occurrences of dangerous function calls."""

    def __init__(self) -> None:
        self.counts: dict[str, int] = dict(_DANGEROUS_CALLS)
        self.sqlite_fmt_count: int = 0

    # --- helpers ---
    @staticmethod
    def _resolve_name(node: ast.expr) -> str:
        """Best-effort resolution of a call target to a dotted name."""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            value = _CallCounter._resolve_name(node.value)
            if value:
                return f"{value}.{node.attr}"
            return node.attr
        return ""

    # --- visitors ---
    def visit_Call(self, node: ast.Call) -> None:  # noqa: N802
        name = self._resolve_name(node.func)
        if name in self.counts:
            self.counts[name] += 1
        self.generic_visit(node)

    def visit_BinOp(self, node: ast.BinOp) -> None:  # noqa: N802
        """Detect ``"... %s ..." % var`` patterns used for SQL formatting."""
        if isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant):
            if isinstance(node.left.value, str) and _SQLITE_PCT_RE.search(
                node.left.value
            ):
                self.sqlite_fmt_count += 1
        self.generic_visit(node)


def extract_ast_features(source: str) -> dict[str, int]:
    """Return a dict of vulnerability-related AST feature counts.

    Keys: each of the dangerous call names  + ``sqlite_pct_fmt``.
    If parsing fails, all counts are 0.
    """
    counter = _CallCounter()
    try:
        tree = ast.parse(source)
        counter.visit(tree)
    except SyntaxError:
        pass  # unparseable → all zeros

    features = dict(counter.counts)
    features["sqlite_pct_fmt"] = counter.sqlite_fmt_count
    return features


# ---------------------------------------------------------------------------
# Combined Feature Vector
# ---------------------------------------------------------------------------

# Canonical order for the AST features (must stay stable across train/predict)
AST_FEATURE_NAMES = sorted(list(_DANGEROUS_CALLS.keys()) + ["sqlite_pct_fmt"])

# Bandit-derived feature names (must stay stable across train/predict)
BANDIT_FEATURE_NAMES = [
    "number_of_issues",
    "high_severity_count",
    "medium_count",
    "low_count",
]


def build_tfidf_vectorizer(
    corpus: list[str], max_features: int = 200
) -> TfidfVectorizer:
    """Fit a TF-IDF vectorizer on the *corpus* of source-code strings."""
    tokenized = [" ".join(tokenize_code(src)) for src in corpus]
    vec = TfidfVectorizer(max_features=max_features)
    vec.fit(tokenized)
    return vec


def build_feature_vector(
    source: str,
    tfidf_vectorizer: TfidfVectorizer,
    bandit_counts: dict[str, int] | None = None,
) -> np.ndarray:
    """Build a combined feature vector (TF-IDF + AST + Bandit) for *source*.

    Parameters
    ----------
    source : Python source code string
    tfidf_vectorizer : fitted TfidfVectorizer
    bandit_counts : optional dict from ``scanner.get_bandit_feature_counts()``.
        If ``None``, Bandit features are set to 0.

    Returns a 1-D numpy array of shape ``(n_tfidf + n_ast + n_bandit,)``.
    """
    # TF-IDF part
    tokenized = " ".join(tokenize_code(source))
    tfidf_vec = tfidf_vectorizer.transform([tokenized]).toarray()[0]

    # AST part
    ast_feats = extract_ast_features(source)
    ast_vec = np.array([ast_feats[name] for name in AST_FEATURE_NAMES], dtype=float)

    # Bandit part
    if bandit_counts is None:
        bandit_counts = {name: 0 for name in BANDIT_FEATURE_NAMES}
    bandit_vec = np.array(
        [bandit_counts.get(name, 0) for name in BANDIT_FEATURE_NAMES], dtype=float
    )

    return np.concatenate([tfidf_vec, ast_vec, bandit_vec])
