"""
tests/test_scanner.py – Unit tests for core/scanner.py (Bandit JSON parsing).
"""

import json
import pytest
from core.scanner import parse_bandit_output, get_bandit_feature_counts


class TestParseBanditOutput:
    def test_parse_valid_results(self):
        mock_output = json.dumps({
            "results": [
                {
                    "filename": "demo_project/vuln_eval.py",
                    "line_number": 5,
                    "issue_text": "Use of eval detected.",
                    "issue_severity": "HIGH",
                    "issue_confidence": "HIGH",
                },
                {
                    "filename": "demo_project/vuln_eval.py",
                    "line_number": 10,
                    "issue_text": "Use of exec detected.",
                    "issue_severity": "MEDIUM",
                    "issue_confidence": "HIGH",
                },
                {
                    "filename": "demo_project/vuln_db.py",
                    "line_number": 12,
                    "issue_text": "Possible SQL injection via string formatting.",
                    "issue_severity": "HIGH",
                    "issue_confidence": "MEDIUM",
                },
            ]
        })

        result = parse_bandit_output(mock_output)

        assert "demo_project/vuln_eval.py" in result
        assert "demo_project/vuln_db.py" in result
        assert len(result["demo_project/vuln_eval.py"]) == 2
        assert len(result["demo_project/vuln_db.py"]) == 1

        finding = result["demo_project/vuln_eval.py"][0]
        assert finding["file"] == "demo_project/vuln_eval.py"
        assert finding["line_number"] == 5
        assert finding["issue_text"] == "Use of eval detected."
        assert finding["severity"] == "HIGH"
        assert finding["confidence"] == "HIGH"

    def test_parse_empty_results(self):
        mock_output = json.dumps({"results": []})
        result = parse_bandit_output(mock_output)
        assert result == {}

    def test_parse_no_results_key(self):
        mock_output = json.dumps({"errors": []})
        result = parse_bandit_output(mock_output)
        assert result == {}

    def test_parse_empty_string(self):
        result = parse_bandit_output("")
        assert result == {}

    def test_parse_invalid_json(self):
        result = parse_bandit_output("this is not json {{{")
        assert result == {}

    def test_parse_none_equivalent(self):
        result = parse_bandit_output("   ")
        assert result == {}


class TestGetBanditFeatureCounts:
    def test_empty_findings(self):
        counts = get_bandit_feature_counts([])
        assert counts["number_of_issues"] == 0
        assert counts["high_severity_count"] == 0
        assert counts["medium_count"] == 0
        assert counts["low_count"] == 0

    def test_mixed_severities(self):
        findings = [
            {"severity": "HIGH", "issue_text": "eval"},
            {"severity": "HIGH", "issue_text": "exec"},
            {"severity": "MEDIUM", "issue_text": "hardcoded password"},
            {"severity": "LOW", "issue_text": "assert used"},
        ]
        counts = get_bandit_feature_counts(findings)
        assert counts["number_of_issues"] == 4
        assert counts["high_severity_count"] == 2
        assert counts["medium_count"] == 1
        assert counts["low_count"] == 1

    def test_all_high(self):
        findings = [{"severity": "HIGH"}] * 3
        counts = get_bandit_feature_counts(findings)
        assert counts["number_of_issues"] == 3
        assert counts["high_severity_count"] == 3
        assert counts["medium_count"] == 0
        assert counts["low_count"] == 0
