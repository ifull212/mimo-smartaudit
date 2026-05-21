"""Report Generator — combines all audit passes into structured report."""
import json
import logging
from datetime import datetime
from typing import List

logger = logging.getLogger(__name__)


class ReportGenerator:
    """Generate structured audit reports from multi-pass analysis."""
    
    SEVERITY_COLORS = {
        "critical": "#FF0000",
        "high": "#FF6600",
        "medium": "#FFAA00",
        "low": "#00AA00",
        "informational": "#0066FF",
    }
    
    def generate(self, contract_name: str, pattern_results, 
                 reasoning_results: list, cross_results: list,
                 elapsed_seconds: float) -> dict:
        """Generate complete audit report."""
        all_findings = []
        
        # Pattern findings
        for f in pattern_results.findings:
            all_findings.append({
                "source": "pattern",
                "severity": f.severity,
                "category": f.category,
                "title": f.title,
                "description": f.description,
                "line": f.line_number,
                "code": f.code_snippet,
                "recommendation": f.recommendation,
            })
        
        # Reasoning findings
        for f in reasoning_results:
            all_findings.append({
                "source": "reasoning",
                "severity": f.get("severity", "medium"),
                "category": f.get("category", "unknown"),
                "title": f.get("title", "Unknown Finding"),
                "description": f.get("description", ""),
                "line": f.get("line_hint", 0),
                "impact": f.get("impact", ""),
                "recommendation": f.get("recommendation", ""),
            })
        
        # Cross-function findings
        for f in cross_results:
            all_findings.append({
                "source": "cross-function",
                "severity": f.get("severity", "medium"),
                "category": f.get("category", "unknown"),
                "title": f.get("title", "Unknown Finding"),
                "description": f.get("description", ""),
                "recommendation": f.get("recommendation", ""),
            })
        
        # Count by severity
        counts = {}
        for sev in ["critical", "high", "medium", "low", "informational"]:
            counts[sev] = sum(1 for f in all_findings if f["severity"] == sev)
        
        report = {
            "contract": contract_name,
            "timestamp": datetime.now().isoformat(),
            "summary": {
                "total_findings": len(all_findings),
                "critical": counts["critical"],
                "high": counts["high"],
                "medium": counts["medium"],
                "low": counts["low"],
                "informational": counts["informational"],
                "risk_score": pattern_results.risk_score,
                "elapsed_seconds": round(elapsed_seconds, 2),
            },
            "solidity_version": pattern_results.solidity_version,
            "features": {
                "has_payable": pattern_results.has_payable,
                "has_delegatecall": pattern_results.has_delegatecall,
                "has_selfdestruct": pattern_results.has_selfdestruct,
                "external_calls": pattern_results.external_calls,
            },
            "findings": all_findings,
        }
        
        logger.info("Report generated: %d findings (%d critical, %d high)",
                     len(all_findings), counts["critical"], counts["high"])
        return report
    
    def to_markdown(self, report: dict) -> str:
        """Export report as Markdown."""
        s = report["summary"]
        lines = [
            f"# SmartAudit Report: {report['contract']}",
            f"**Date:** {report['timestamp']}",
            f"**Solidity:** {report['solidity_version']}",
            f"**Risk Score:** {s['risk_score']}/100",
            f"**Audit Time:** {s['elapsed_seconds']}s",
            "",
            "## Summary",
            f"| Severity | Count |",
            f"|---|---|",
            f"| Critical | {s['critical']} |",
            f"| High | {s['high']} |",
            f"| Medium | {s['medium']} |",
            f"| Low | {s['low']} |",
            f"| Info | {s['informational']} |",
            "",
            "## Findings",
        ]
        
        for i, f in enumerate(report["findings"], 1):
            lines.append(f"### {i}. [{f['severity'].upper()}] {f['title']}")
            lines.append(f"**Category:** {f['category']}")
            lines.append(f"**Description:** {f['description']}")
            if f.get("code"):
                lines.append(f"```solidity\n{f['code']}\n```")
            if f.get("recommendation"):
                lines.append(f"**Recommendation:** {f['recommendation']}")
            lines.append("")
        
        return "\n".join(lines)
    
    def to_json(self, report: dict, filepath: str):
        """Export report as JSON."""
        with open(filepath, "w") as f:
            json.dump(report, f, indent=2)
        logger.info("Report saved to %s", filepath)
