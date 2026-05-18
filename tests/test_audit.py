"""
test_audit.py — Tests for mimo-smartaudit: scanner, analyzer, reporter, deduplication.
"""

import json
import os
import tempfile
from pathlib import Path

import pytest

from src.scanner import SolidityScanner, ParsedContract
from src.analyzer import (
    Finding,
    build_context,
    build_pass1_prompt,
    build_pass2_prompt,
    build_pass3_prompt,
    parse_findings_response,
    deduplicate_findings,
    VULNERABILITY_CATEGORIES,
)
from src.auditor import AuditResult
from src.reporter import generate_report

EXAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "examples")


# ── Scanner Tests ──────────────────────────────────────────────────────

class TestScanner:
    def test_parse_vulnerable_bank(self):
        """Scanner should extract contract name, functions, and state variables."""
        scanner = SolidityScanner()
        path = os.path.join(EXAMPLES_DIR, "VulnerableBank.sol")
        contract = scanner.scan_file(path)

        assert contract.contract_name == "VulnerableBank"
        assert contract.contract_type == "contract"
        assert "0.8.19" in contract.pragma
        assert len(contract.functions) >= 4  # constructor, deposit, withdraw, transferOwnership, getBalance
        assert len(contract.state_variables) >= 2  # balances, owner
        assert len(contract.events) >= 2  # Deposit, Withdrawal

    def test_parse_unsafe_token(self):
        """Scanner should parse the UnsafeToken contract correctly."""
        scanner = SolidityScanner()
        path = os.path.join(EXAMPLES_DIR, "UnsafeToken.sol")
        contract = scanner.scan_file(path)

        assert contract.contract_name == "UnsafeToken"
        assert any(f.name == "mint" for f in contract.functions)
        assert any(f.name == "transfer" for f in contract.functions)
        assert any(f.name == "transferFrom" for f in contract.functions)
        assert any(f.name == "destroy" for f in contract.functions)

    def test_parse_inline_source(self):
        """Scanner should handle inline source strings."""
        scanner = SolidityScanner()
        source = '''
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.0;

        contract Simple {
            uint256 public value;

            function set(uint256 v) public {
                value = v;
            }

            function get() public view returns (uint256) {
                return value;
            }
        }
        '''
        contract = scanner.parse_source(source)
        assert contract.contract_name == "Simple"
        assert len(contract.functions) == 2
        assert len(contract.state_variables) == 1
        assert contract.state_variables[0].name == "value"

    def test_scan_directory(self):
        """Scanner should find all .sol files in the examples directory."""
        scanner = SolidityScanner()
        contracts = scanner.scan_directory(EXAMPLES_DIR)
        assert len(contracts) == 2
        names = {c.contract_name for c in contracts}
        assert "VulnerableBank" in names
        assert "UnsafeToken" in names


# ── Analyzer / Prompt Tests ────────────────────────────────────────────

class TestAnalyzer:
    def test_build_context_includes_key_sections(self):
        """Context should include source code, functions, and state variables."""
        scanner = SolidityScanner()
        path = os.path.join(EXAMPLES_DIR, "VulnerableBank.sol")
        contract = scanner.scan_file(path)
        context = build_context(contract)

        assert "VulnerableBank" in context
        assert "State Variables" in context
        assert "Functions" in context
        assert "Source Code" in context
        assert "balances" in context
        assert "withdraw" in context

    def test_build_pass1_prompt_structure(self):
        """Pass 1 prompt should have system + user messages."""
        scanner = SolidityScanner()
        path = os.path.join(EXAMPLES_DIR, "VulnerableBank.sol")
        contract = scanner.scan_file(path)
        messages = build_pass1_prompt(contract)

        assert len(messages) == 2
        assert messages[0]["role"] == "system"
        assert messages[1]["role"] == "user"
        assert "findings" in messages[1]["content"]
        assert "reentrancy" in messages[1]["content"]

    def test_build_pass2_prompt_incorporates_findings(self):
        """Pass 2 prompt should include pass-1 findings."""
        scanner = SolidityScanner()
        path = os.path.join(EXAMPLES_DIR, "VulnerableBank.sol")
        contract = scanner.scan_file(path)
        findings = [
            Finding(
                category="reentrancy",
                severity="critical",
                title="Reentrancy in withdraw",
                description="External call before state update",
                line_start=35,
                line_end=45,
                function_name="withdraw",
            )
        ]
        messages = build_pass2_prompt(contract, findings)
        assert "Pass 1 Findings" in messages[1]["content"]
        assert "reentrancy" in messages[1]["content"]

    def test_build_pass3_prompt(self):
        """Pass 3 prompt should reference findings."""
        scanner = SolidityScanner()
        path = os.path.join(EXAMPLES_DIR, "VulnerableBank.sol")
        contract = scanner.scan_file(path)
        findings = [
            Finding(
                category="access-control",
                severity="high",
                title="Missing access control",
                description="transferOwnership has no modifier",
                function_name="transferOwnership",
            )
        ]
        messages = build_pass3_prompt(contract, findings)
        assert "Recommendation" in messages[0]["content"] or "remediation" in messages[0]["content"].lower()
        assert "access-control" in messages[1]["content"]


# ── Finding Deduplication ──────────────────────────────────────────────

class TestDeduplication:
    def test_deduplicate_removes_exact_duplicates(self):
        """Exact duplicate findings should be collapsed to one."""
        findings = [
            Finding(category="reentrancy", severity="critical", title="R1", description="d1",
                    line_start=10, line_end=20, function_name="withdraw"),
            Finding(category="reentrancy", severity="critical", title="R1-dup", description="d1-dup",
                    line_start=10, line_end=20, function_name="withdraw"),
        ]
        result = deduplicate_findings(findings)
        assert len(result) == 1

    def test_deduplicate_keeps_different_functions(self):
        """Same issue in different functions should remain separate."""
        findings = [
            Finding(category="reentrancy", severity="critical", title="R1", description="d1",
                    line_start=10, line_end=20, function_name="withdraw"),
            Finding(category="reentrancy", severity="high", title="R2", description="d2",
                    line_start=30, line_end=40, function_name="deposit"),
        ]
        result = deduplicate_findings(findings)
        assert len(result) == 2

    def test_deduplicate_keeps_higher_severity(self):
        """When duplicates exist, keep the higher severity one."""
        findings = [
            Finding(category="reentrancy", severity="low", title="R-low", description="d",
                    line_start=10, line_end=20, function_name="f"),
            Finding(category="reentrancy", severity="critical", title="R-crit", description="d",
                    line_start=10, line_end=20, function_name="f"),
        ]
        result = deduplicate_findings(findings)
        assert len(result) == 1
        assert result[0].severity == "critical"


# ── Parse Findings Response ────────────────────────────────────────────

class TestParseResponse:
    def test_parse_valid_findings_json(self):
        """parse_findings_response should correctly parse structured JSON."""
        data = {
            "findings": [
                {
                    "category": "reentrancy",
                    "severity": "critical",
                    "title": "Reentrancy in withdraw",
                    "description": "External call before state update",
                    "line_start": 35,
                    "line_end": 45,
                    "function_name": "withdraw",
                    "recommendation": "Use checks-effects-interactions pattern",
                    "code_snippet": "msg.sender.call{value: balance}(\"\")",
                    "confidence": "high",
                }
            ]
        }
        findings = parse_findings_response(data)
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert findings[0].category == "reentrancy"
        assert findings[0].function_name == "withdraw"

    def test_parse_empty_findings(self):
        """Empty findings array should return empty list."""
        assert parse_findings_response({"findings": []}) == []
        assert parse_findings_response({}) == []


# ── Reporter Tests ─────────────────────────────────────────────────────

class TestReporter:
    def test_generate_report_with_findings(self):
        """Report should include executive summary and findings."""
        scanner = SolidityScanner()
        path = os.path.join(EXAMPLES_DIR, "VulnerableBank.sol")
        contract = scanner.scan_file(path)
        result = AuditResult(
            contract=contract,
            findings=[
                Finding(
                    category="reentrancy",
                    severity="critical",
                    title="Reentrancy in withdraw",
                    description="External call before state update in withdraw()",
                    line_start=35,
                    line_end=45,
                    function_name="withdraw",
                    recommendation="Use ReentrancyGuard or checks-effects-interactions",
                ),
                Finding(
                    category="access-control",
                    severity="high",
                    title="Missing ownership check",
                    description="transferOwnership has no access control",
                    line_start=55,
                    line_end=58,
                    function_name="transferOwnership",
                ),
            ],
            passes_completed=3,
            recommendations=[
                {
                    "title": "Add ReentrancyGuard",
                    "priority": 1,
                    "fix_description": "Use OpenZeppelin's ReentrancyGuard modifier",
                    "code_example": "function withdraw() public nonReentrant { ... }",
                }
            ],
        )
        report = generate_report([result])

        assert "Smart Contract Audit Report" in report
        assert "VulnerableBank" in report
        assert "CRITICAL" in report
        assert "reentrancy" in report
        assert "ReentrancyGuard" in report
        assert "MiMo V2.5-Pro" in report

    def test_generate_report_no_findings(self):
        """Report with no findings should still generate cleanly."""
        scanner = SolidityScanner()
        path = os.path.join(EXAMPLES_DIR, "VulnerableBank.sol")
        contract = scanner.scan_file(path)
        result = AuditResult(contract=contract, findings=[], passes_completed=3)
        report = generate_report([result])
        assert "Total findings: 0" in report
        assert "VulnerableBank" in report

    def test_report_written_to_file(self):
        """Report should be writable to a temp file."""
        from src.reporter import report_to_file

        scanner = SolidityScanner()
        path = os.path.join(EXAMPLES_DIR, "VulnerableBank.sol")
        contract = scanner.scan_file(path)
        result = AuditResult(contract=contract, findings=[], passes_completed=3)
        report = generate_report([result])

        with tempfile.NamedTemporaryFile(mode="w", suffix=".md", delete=False) as f:
            tmppath = f.name
        try:
            report_to_file(report, tmppath)
            with open(tmppath) as f:
                content = f.read()
            assert "Smart Contract Audit Report" in content
        finally:
            os.unlink(tmppath)
