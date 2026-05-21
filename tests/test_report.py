"""Tests for report generator."""
import pytest
import sys
import json
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.report_generator import ReportGenerator
from src.pattern_analyzer import PatternResult, Finding


class TestReportGenerator:
    def setup_method(self):
        self.gen = ReportGenerator()
    
    def _mock_report(self):
        pattern = PatternResult(
            findings=[
                Finding("critical", "reentrancy", "Reentrancy", "External call", 10),
                Finding("high", "tx-origin", "tx.origin", "Auth issue", 5),
            ],
            solidity_version="^0.8.0",
            has_payable=True,
        )
        return self.gen.generate(
            contract_name="TestContract",
            pattern_results=pattern,
            reasoning_results=[{"severity": "medium", "category": "logic", "title": "Logic bug", "description": "Test"}],
            cross_results=[],
            elapsed_seconds=2.5,
        )
    
    def test_report_structure(self):
        report = self._mock_report()
        assert report["contract"] == "TestContract"
        assert "summary" in report
        assert "findings" in report
    
    def test_severity_counts(self):
        report = self._mock_report()
        assert report["summary"]["critical"] == 1
        assert report["summary"]["high"] == 1
        assert report["summary"]["medium"] == 1
    
    def test_total_findings(self):
        report = self._mock_report()
        assert report["summary"]["total_findings"] == 3
    
    def test_markdown_export(self):
        report = self._mock_report()
        md = self.gen.to_markdown(report)
        assert "# SmartAudit Report" in md
        assert "CRITICAL" in md
        assert "Reentrancy" in md
    
    def test_json_export(self):
        report = self._mock_report()
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            self.gen.to_json(report, f.name)
            loaded = json.loads(Path(f.name).read_text())
            assert loaded["contract"] == "TestContract"
