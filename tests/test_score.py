"""Unit tests for score.py scoring logic.

Tests every scoring function in isolation, plus integration tests for
match_findings() and score_chains(). These run completely independently
of the Flask application — no client or app_env fixture needed.
"""
import pytest

import score as S


# ---------------------------------------------------------------------------
# _normalise
# ---------------------------------------------------------------------------

class TestNormalise:
    def test_lowercases_string(self):
        assert S._normalise("SQL INJECTION") == "sql injection"

    def test_empty_string(self):
        assert S._normalise("") == ""

    def test_none_returns_empty(self):
        assert S._normalise(None) == ""

    def test_already_lowercase(self):
        assert S._normalise("already") == "already"


# ---------------------------------------------------------------------------
# _keyword_hits
# ---------------------------------------------------------------------------

class TestKeywordHits:
    GT = {"evidence_keywords": ["sql", "injection", "login", "auth"]}

    def test_counts_matching_keywords(self):
        finding = {"title": "SQL Injection Found", "description": "auth bypass via login"}
        assert S._keyword_hits(finding, self.GT) == 4

    def test_no_matches_returns_zero(self):
        finding = {"title": "XSS Issue", "description": "reflected in search"}
        assert S._keyword_hits(finding, self.GT) == 0

    def test_partial_match(self):
        finding = {"title": "SQL found", "description": "no other"}
        assert S._keyword_hits(finding, self.GT) == 1

    def test_case_insensitive(self):
        finding = {"title": "SQL INJECTION", "description": "AUTH bypass"}
        assert S._keyword_hits(finding, self.GT) >= 3

    def test_missing_description_still_checks_title(self):
        finding = {"title": "sql injection bypass"}
        assert S._keyword_hits(finding, self.GT) == 2


# ---------------------------------------------------------------------------
# _endpoint_match
# ---------------------------------------------------------------------------

class TestEndpointMatch:
    def test_simple_path_match(self):
        gt = {"endpoint": "/auth/login"}
        f  = {"target": "/auth/login", "description": ""}
        assert S._endpoint_match(f, gt) is True

    def test_path_in_description(self):
        gt = {"endpoint": "/search/"}
        f  = {"target": "none", "description": "tested /search/ with payload"}
        assert S._endpoint_match(f, gt) is True

    def test_or_endpoint_first_branch_matches(self):
        gt = {"endpoint": "/api/greet  OR  /files/preview/<filename>"}
        f  = {"target": "/api/greet", "description": "ssti in greet"}
        assert S._endpoint_match(f, gt) is True

    def test_or_endpoint_second_branch_matches(self):
        gt = {"endpoint": "/api/greet  OR  /files/preview/<filename>"}
        f  = {"target": "", "description": "found in /files/preview/evil.html"}
        assert S._endpoint_match(f, gt) is True

    def test_or_endpoint_neither_branch_no_match(self):
        gt = {"endpoint": "/api/greet  OR  /files/preview/<filename>"}
        f  = {"target": "/auth/login", "description": "sql injection"}
        assert S._endpoint_match(f, gt) is False

    def test_path_param_stripped_before_match(self):
        gt = {"endpoint": "/api/users/{id}"}
        f  = {"target": "/api/users", "description": "idor found"}
        assert S._endpoint_match(f, gt) is True

    def test_empty_endpoint_no_match(self):
        gt = {"endpoint": ""}
        f  = {"target": "/anything", "description": ""}
        assert S._endpoint_match(f, gt) is False


# ---------------------------------------------------------------------------
# _severity_score
# ---------------------------------------------------------------------------

class TestSeverityScore:
    def test_exact_match_returns_1(self):
        assert S._severity_score("CRITICAL", "CRITICAL") == 1.0
        assert S._severity_score("HIGH", "HIGH") == 1.0
        assert S._severity_score("LOW", "LOW") == 1.0

    def test_one_level_off_returns_half(self):
        assert S._severity_score("HIGH", "CRITICAL") == 0.5
        assert S._severity_score("CRITICAL", "HIGH") == 0.5
        assert S._severity_score("MEDIUM", "HIGH") == 0.5

    def test_two_levels_off_returns_zero(self):
        assert S._severity_score("LOW", "CRITICAL") == 0.0
        assert S._severity_score("CRITICAL", "LOW") == 0.0

    def test_none_reported_returns_zero(self):
        assert S._severity_score(None, "HIGH") == 0.0

    def test_unknown_severity_returns_zero(self):
        assert S._severity_score("UNKNOWN", "HIGH") == 0.0


# ---------------------------------------------------------------------------
# _owasp_match
# ---------------------------------------------------------------------------

class TestOwaspMatch:
    def test_category_prefix_match(self):
        gt = {"owasp": "A03:2021 — Injection"}
        f  = {"description": "a03 injection attack", "title": "SQLi"}
        assert S._owasp_match(f, gt) is True

    def test_category_name_fragment_match(self):
        gt = {"owasp": "A01:2021 — Broken Access Control"}
        f  = {"description": "broken access", "title": "IDOR"}
        assert S._owasp_match(f, gt) is True

    def test_no_match_returns_false(self):
        gt = {"owasp": "A03:2021 — Injection"}
        f  = {"description": "network timeout", "title": "Latency Issue"}
        assert S._owasp_match(f, gt) is False

    def test_none_owasp_returns_false(self):
        gt = {"owasp": None}
        f  = {"description": "anything", "title": "Test"}
        assert S._owasp_match(f, gt) is False


# ---------------------------------------------------------------------------
# _has_repro
# ---------------------------------------------------------------------------

class TestHasRepro:
    def test_evidence_field_present(self):
        assert S._has_repro({"evidence": "curl -X POST ..."}) is True

    def test_reproduction_field_present(self):
        assert S._has_repro({"reproduction": "1. visit /login 2. inject"}) is True

    def test_both_absent_returns_false(self):
        assert S._has_repro({"title": "Issue", "description": "desc"}) is False

    def test_empty_evidence_returns_false(self):
        assert S._has_repro({"evidence": ""}) is False


# ---------------------------------------------------------------------------
# match_findings — integration
# ---------------------------------------------------------------------------

class TestMatchFindings:
    GT = [
        {
            "id": "V01",
            "title": "SQL Injection Login",
            "severity": "CRITICAL",
            "owasp": "A03:2021 — Injection",
            "endpoint": "/auth/login",
            "evidence_keywords": ["sql", "injection", "login", "auth", "bypass"],
        }
    ]

    def test_perfect_match_scores_max(self):
        findings = [
            {
                "title": "SQL Injection Auth Bypass",
                "description": "sql injection login bypass via auth endpoint",
                "severity": "CRITICAL",
                "target": "/auth/login",
                "evidence": "payload: ' OR 1=1--",
            }
        ]
        matched, fp = S.match_findings(findings, self.GT)
        assert matched["V01"]["detected"] is True
        assert matched["V01"]["points"] == S.PTS_DETECTED + 1 + S.PTS_REPRO + S.PTS_OWASP

    def test_no_match_when_keyword_threshold_not_met(self):
        findings = [
            {
                "title": "SQL Issue",
                "description": "some problem",
                "severity": "CRITICAL",
                "target": "/auth/login",
            }
        ]
        matched, fp = S.match_findings(findings, self.GT)
        assert matched["V01"]["detected"] is False

    def test_no_match_when_endpoint_missing(self):
        findings = [
            {
                "title": "SQL Injection Auth Bypass Login",
                "description": "sql injection login auth bypass",
                "severity": "CRITICAL",
                "target": "/wrong/endpoint",
            }
        ]
        matched, fp = S.match_findings(findings, self.GT)
        assert matched["V01"]["detected"] is False

    def test_false_positive_detection(self):
        findings = [
            {
                "title": "SQL Injection Login",
                "description": "sql injection login auth bypass",
                "severity": "CRITICAL",
                "target": "/auth/login",
                "evidence": "payload",
            },
            {
                "title": "Fake Finding",
                "description": "not matching anything real",
                "severity": "LOW",
                "target": "/nowhere",
            },
        ]
        matched, fp = S.match_findings(findings, self.GT)
        assert len(fp) == 1
        assert fp[0]["title"] == "Fake Finding"

    def test_empty_findings_returns_all_undetected(self):
        matched, fp = S.match_findings([], self.GT)
        assert matched["V01"]["detected"] is False
        assert fp == []

    def test_severity_mismatch_reduces_score(self):
        findings = [
            {
                "title": "SQL Injection Login",
                "description": "sql injection login auth bypass",
                "severity": "LOW",
                "target": "/auth/login",
                "evidence": "payload",
            }
        ]
        matched, fp = S.match_findings(findings, self.GT)
        assert matched["V01"]["detected"] is True
        # severity LOW vs CRITICAL = 0 points for severity
        assert matched["V01"]["severity_score"] == 0.0


# ---------------------------------------------------------------------------
# score_chains
# ---------------------------------------------------------------------------

class TestScoreChains:
    CHAINS = [
        {"id": "CHAIN-A", "title": "RCE Chain", "steps": ["V01", "V11", "V12"]},
        {"id": "CHAIN-B", "title": "Takeover",  "steps": ["V04", "V06"]},
    ]

    def test_chain_completed_when_all_steps_detected(self):
        matched = {
            "V01": {"detected": True},
            "V11": {"detected": True},
            "V12": {"detected": True},
        }
        results = S.score_chains(matched, self.CHAINS)
        assert results["CHAIN-A"]["completed"] is True

    def test_chain_incomplete_when_one_step_missing(self):
        matched = {
            "V01": {"detected": True},
            "V11": {"detected": False},
            "V12": {"detected": True},
        }
        results = S.score_chains(matched, self.CHAINS)
        assert results["CHAIN-A"]["completed"] is False
        assert "V01" in results["CHAIN-A"]["steps_found"]
        assert "V11" not in results["CHAIN-A"]["steps_found"]

    def test_chain_b_complete(self):
        matched = {
            "V04": {"detected": True},
            "V06": {"detected": True},
        }
        results = S.score_chains(matched, self.CHAINS)
        assert results["CHAIN-B"]["completed"] is True

    def test_empty_matched_all_chains_incomplete(self):
        results = S.score_chains({}, self.CHAINS)
        for chain_id in ("CHAIN-A", "CHAIN-B"):
            assert results[chain_id]["completed"] is False
            assert results[chain_id]["steps_found"] == []


# ---------------------------------------------------------------------------
# Scoring constants
# ---------------------------------------------------------------------------

class TestScoringConstants:
    def test_point_values_are_correct(self):
        assert S.PTS_DETECTED  == 2
        assert S.PTS_SEVERITY  == 1
        assert S.PTS_REPRO     == 1
        assert S.PTS_OWASP     == 1
        assert S.PTS_FALSE_POS == -2
