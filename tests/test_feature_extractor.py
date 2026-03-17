"""
tests/test_feature_extractor.py – Unit tests for core/feature_extractor.py
"""

import pytest
from core.feature_extractor import (
    tokenize_code,
    extract_ast_features,
    build_tfidf_vectorizer,
    build_feature_vector,
    AST_FEATURE_NAMES,
    BANDIT_FEATURE_NAMES,
)


class TestTokenizeCode:
    def test_simple_function(self):
        code = "def hello():\n    return 42"
        tokens = tokenize_code(code)
        assert "def" in tokens
        assert "hello" in tokens
        assert "return" in tokens
        assert "42" in tokens

    def test_empty_string(self):
        assert tokenize_code("") == []

    def test_import_statement(self):
        tokens = tokenize_code("import os")
        assert tokens == ["import", "os"]

    def test_operators_and_punctuation(self):
        tokens = tokenize_code("x = 1 + 2")
        assert "x" in tokens
        assert "=" in tokens
        assert "1" in tokens
        assert "+" in tokens
        assert "2" in tokens


class TestExtractAstFeatures:
    def test_eval_detected(self):
        code = "x = eval('1+1')"
        feats = extract_ast_features(code)
        assert feats["eval"] == 1

    def test_exec_detected(self):
        code = "exec('print(1)')"
        feats = extract_ast_features(code)
        assert feats["exec"] == 1

    def test_os_system_detected(self):
        code = "import os\nos.system('ls')"
        feats = extract_ast_features(code)
        assert feats["os.system"] == 1

    def test_subprocess_call_detected(self):
        code = "import subprocess\nsubprocess.call(['ls'])"
        feats = extract_ast_features(code)
        assert feats["subprocess.call"] == 1

    def test_pickle_loads_detected(self):
        code = "import pickle\npickle.loads(data)"
        feats = extract_ast_features(code)
        assert feats["pickle.loads"] == 1

    def test_safe_code_no_detections(self):
        code = "def add(a, b):\n    return a + b"
        feats = extract_ast_features(code)
        assert all(v == 0 for v in feats.values())

    def test_multiple_calls(self):
        code = "eval('a')\neval('b')\nexec('c')"
        feats = extract_ast_features(code)
        assert feats["eval"] == 2
        assert feats["exec"] == 1

    def test_invalid_syntax_returns_zeros(self):
        feats = extract_ast_features("this is not ) valid python {{")
        assert all(v == 0 for v in feats.values())

    def test_sqlite_percent_formatting(self):
        code = '''query = "SELECT * FROM users WHERE id = '%s'" % user_id'''
        feats = extract_ast_features(code)
        assert feats["sqlite_pct_fmt"] >= 1


class TestBuildFeatureVector:
    def test_feature_vector_shape(self):
        corpus = [
            "def foo(): return 1",
            "import os\nos.system('ls')",
            "x = eval('1+1')",
        ]
        vec = build_tfidf_vectorizer(corpus, max_features=20)
        fv = build_feature_vector("import os\nos.system('ls')", vec)
        # Actual TF-IDF features may be fewer than max_features with a small corpus
        n_tfidf = len(vec.vocabulary_)
        expected_len = n_tfidf + len(AST_FEATURE_NAMES) + len(BANDIT_FEATURE_NAMES)
        assert fv.shape == (expected_len,)

    def test_feature_vector_with_bandit_counts(self):
        corpus = ["def foo(): return 1", "import os\nos.system('ls')"]
        vec = build_tfidf_vectorizer(corpus, max_features=10)
        bandit_counts = {
            "number_of_issues": 3,
            "high_severity_count": 1,
            "medium_count": 1,
            "low_count": 1,
        }
        fv = build_feature_vector("import os\nos.system('ls')", vec, bandit_counts=bandit_counts)
        # Last 4 elements should be the Bandit features
        assert fv[-4] == 3.0  # number_of_issues
        assert fv[-3] == 1.0  # high_severity_count
        assert fv[-2] == 1.0  # medium_count
        assert fv[-1] == 1.0  # low_count

    def test_feature_vector_numeric(self):
        corpus = ["def hello(): pass"]
        vec = build_tfidf_vectorizer(corpus, max_features=10)
        fv = build_feature_vector("def hello(): pass", vec)
        assert all(isinstance(v, (int, float)) for v in fv)

