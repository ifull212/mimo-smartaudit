"""
auditor.py — Orchestrates the multi-pass audit pipeline using MiMo V2.5-Pro.
"""

from dataclasses import dataclass, field
from typing import Optional

from .scanner import ParsedContract, SolidityScanner
from .analyzer import (
    Finding,
    build_pass1_prompt,
    build_pass2_prompt,
    build_pass3_prompt,
    parse_findings_response,
    deduplicate_findings,
)
from .platform_client import MiMoClient, APIConfig


@dataclass
class AuditResult:
    """Complete audit result for a single contract."""
    contract: ParsedContract
    findings: list[Finding] = field(default_factory=list)
    recommendations: list[dict] = field(default_factory=list)
    passes_completed: int = 0
    error: str = ""


class Auditor:
    """
    Multi-pass smart contract auditor using MiMo V2.5-Pro long-chain reasoning.

    Pipeline:
      Pass 1 — Pattern detection (individual function analysis)
      Pass 2 — Cross-function analysis (state dependencies, compound risks)
      Pass 3 — Recommendation generation (prioritized remediation)
    """

    def __init__(self, client: Optional[MiMoClient] = None, config: Optional[APIConfig] = None):
        self.client = client or MiMoClient(config or APIConfig())

    def audit_contract(self, contract: ParsedContract) -> AuditResult:
        """Run the full 3-pass audit on a parsed contract."""
        result = AuditResult(contract=contract)

        try:
            # Pass 1: Pattern detection
            pass1_findings = self._run_pass1(contract)
            result.passes_completed = 1

            # Pass 2: Cross-function analysis
            pass2_findings = self._run_pass2(contract, pass1_findings)
            result.passes_completed = 2

            # Combine and deduplicate
            all_findings = pass1_findings + pass2_findings
            result.findings = deduplicate_findings(all_findings)

            # Pass 3: Recommendations
            result.recommendations = self._run_pass3(contract, result.findings)
            result.passes_completed = 3

        except Exception as e:
            result.error = str(e)

        return result

    def audit_contracts(self, contracts: list[ParsedContract]) -> list[AuditResult]:
        """Audit multiple contracts."""
        results = []
        for contract in contracts:
            results.append(self.audit_contract(contract))
        return results

    def _run_pass1(self, contract: ParsedContract) -> list[Finding]:
        """Pass 1: Send contract for pattern-based vulnerability detection."""
        messages = build_pass1_prompt(contract)
        data = self.client.chat_json(messages)
        return parse_findings_response(data)

    def _run_pass2(self, contract: ParsedContract, pass1_findings: list[Finding]) -> list[Finding]:
        """Pass 2: Cross-function analysis incorporating pass-1 results."""
        messages = build_pass2_prompt(contract, pass1_findings)
        data = self.client.chat_json(messages)
        return parse_findings_response(data)

    def _run_pass3(self, contract: ParsedContract, findings: list[Finding]) -> list[dict]:
        """Pass 3: Generate prioritized remediation recommendations."""
        if not findings:
            return []
        messages = build_pass3_prompt(contract, findings)
        data = self.client.chat_json(messages)
        return data.get("recommendations", [])
