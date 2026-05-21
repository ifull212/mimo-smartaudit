"""Pattern Analyzer — Pass 1: static pattern matching for known vulns."""
import re
import logging
from dataclasses import dataclass, field
from typing import List

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    severity: str  # critical, high, medium, low, informational
    category: str
    title: str
    description: str
    line_number: int = 0
    code_snippet: str = ""
    recommendation: str = ""


@dataclass
class PatternResult:
    findings: List[Finding] = field(default_factory=list)
    solidity_version: str = ""
    has_payable: bool = False
    has_delegatecall: bool = False
    has_selfdestruct: bool = False
    external_calls: int = 0
    
    @property
    def risk_score(self) -> int:
        score = 0
        weights = {"critical": 10, "high": 7, "medium": 4, "low": 1, "informational": 0}
        for f in self.findings:
            score += weights.get(f.severity, 0)
        return min(score, 100)


VULN_PATTERNS = [
    {
        "pattern": r"\.call\{value:",
        "severity": "high",
        "category": "reentrancy",
        "title": "Potential Reentrancy via call.value",
        "desc": "External call with value transfer before state update. Check for reentrancy guards.",
        "rec": "Use ReentrancyGuard from OpenZeppelin or follow checks-effects-interactions pattern.",
    },
    {
        "pattern": r"delegatecall\(",
        "severity": "critical",
        "category": "delegatecall",
        "title": "Delegatecall Usage Detected",
        "desc": "Delegatecall executes in the caller context. If target is user-controlled, full contract takeover is possible.",
        "rec": "Ensure delegatecall target is immutable and trusted. Never use with user-supplied addresses.",
    },
    {
        "pattern": r"selfdestruct\(|suicide\(",
        "severity": "critical",
        "category": "selfdestruct",
        "title": "Selfdestruct Detected",
        "desc": "Contract can be destroyed, sending all ETH to a specified address. All stored data will be lost.",
        "rec": "Remove selfdestruct unless absolutely necessary. Add access control if retained.",
    },
    {
        "pattern": r"tx\.origin",
        "severity": "high",
        "category": "tx-origin",
        "title": "tx.origin Authentication",
        "desc": "Using tx.origin for authentication is vulnerable to phishing attacks.",
        "rec": "Use msg.sender instead of tx.origin for authentication.",
    },
    {
        "pattern": r"block\.timestamp|now",
        "severity": "low",
        "category": "timestamp-dependence",
        "title": "Block Timestamp Dependence",
        "desc": "Miners can manipulate block.timestamp within ~15 seconds. Not suitable for precise timing.",
        "rec": "Avoid using block.timestamp for critical logic. Use block numbers for relative timing.",
    },
    {
        "pattern": r"pragma solidity \^(.+?);",
        "severity": "informational",
        "category": "version",
        "title": "Floating Solidity Version",
        "desc": "Floating pragma allows compilation with different compiler versions.",
        "rec": "Lock pragma to a specific version (e.g., 0.8.19).",
    },
    {
        "pattern": r"assembly \{[^}]*\bsload\b",
        "severity": "medium",
        "category": "assembly",
        "title": "Direct Storage Access in Assembly",
        "desc": "Direct sload/sstore bypasses Solidity safety checks.",
        "rec": "Document storage slot usage. Verify slot calculations are correct.",
    },
    {
        "pattern": r"\bsend\(\)|\.transfer\(",
        "severity": "medium",
        "category": "gas-limit",
        "title": "Send/Transfer with 2300 Gas Limit",
        "desc": "send() and transfer() forward only 2300 gas, which may fail for contracts.",
        "rec": "Use call{value: amount}("") with reentrancy protection instead.",
    },
    {
        "pattern": r"unchecked\s*\{",
        "severity": "medium",
        "category": "unchecked-math",
        "title": "Unchecked Arithmetic Block",
        "desc": "Unchecked math disables overflow/underflow protection. Verify bounds manually.",
        "rec": "Ensure all arithmetic in unchecked blocks cannot overflow/underflow.",
    },
    {
        "pattern": r"function\s+\w+[^}]*\bpublic\b",
        "severity": "low",
        "category": "access-control",
        "title": "Public Function — Verify Access Control",
        "desc": "Public functions are callable by anyone. Verify if access control is needed.",
        "rec": "Add onlyOwner or role-based access control for sensitive functions.",
    },
]


class PatternAnalyzer:
    """Static pattern matcher for known Solidity vulnerability classes."""
    
    def analyze(self, source: str) -> PatternResult:
        result = PatternResult()
        lines = source.split("\n")
        
        # Extract solidity version
        version_match = re.search(r"pragma solidity (.+?);", source)
        if version_match:
            result.solidity_version = version_match.group(1).strip()
        
        # Check for dangerous features
        result.has_payable = "payable" in source
        result.has_delegatecall = "delegatecall" in source
        result.has_selfdestruct = "selfdestruct" in source or "suicide" in source
        result.external_calls = len(re.findall(r"\.call[({]", source))
        
        # Run vulnerability patterns
        for rule in VULN_PATTERNS:
            for i, line in enumerate(lines, 1):
                if re.search(rule["pattern"], line):
                    finding = Finding(
                        severity=rule["severity"],
                        category=rule["category"],
                        title=rule["title"],
                        description=rule["desc"],
                        line_number=i,
                        code_snippet=line.strip()[:120],
                        recommendation=rule["rec"],
                    )
                    result.findings.append(finding)
                    logger.debug("Found: %s at line %d", rule["title"], i)
        
        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
        result.findings.sort(key=lambda f: severity_order.get(f.severity, 5))
        
        logger.info("Pattern analysis: %d findings, risk score: %d", 
                     len(result.findings), result.risk_score)
        return result
