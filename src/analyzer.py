"""
analyzer.py — Builds context from parsed Solidity, prepares structured
prompts for MiMo V2.5-Pro multi-pass analysis.
"""

from dataclasses import dataclass, field
from typing import Any

from .scanner import ParsedContract, SolidityFunction


# Severity levels ordered by importance
SEVERITIES = ["critical", "high", "medium", "low", "info"]

# Known vulnerability categories
VULNERABILITY_CATEGORIES = [
    "reentrancy",
    "overflow",
    "underflow",
    "access-control",
    "unchecked-external-call",
    "front-running",
    "timestamp-dependence",
    "dos",
    "arbitrary-send",
    "delegatecall",
    "selfdestruct",
    "tx-origin",
    "uninitialized-storage",
    "incorrect-equality",
    "shadowing",
    "locked-ether",
    "bad-randomness",
    "flash-loan",
    "oracle-manipulation",
    "logic-error",
    "gas-optimization",
    "other",
]


@dataclass
class Finding:
    """A single audit finding."""
    category: str
    severity: str
    title: str
    description: str
    line_start: int = 0
    line_end: int = 0
    function_name: str = ""
    recommendation: str = ""
    code_snippet: str = ""
    confidence: str = "medium"  # low, medium, high

    @property
    def dedup_key(self) -> str:
        """Key for deduplication: same category + same lines + same function."""
        return f"{self.category}:{self.function_name}:{self.line_start}:{self.line_end}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "function_name": self.function_name,
            "recommendation": self.recommendation,
            "code_snippet": self.code_snippet,
            "confidence": self.confidence,
        }


def build_context(contract: ParsedContract) -> str:
    """Build a textual context summary of a parsed contract for analysis."""
    parts = []
    parts.append(f"=== Contract: {contract.contract_name} ({contract.contract_type}) ===")
    parts.append(f"File: {contract.filepath}")
    parts.append(f"Solidity version: {contract.pragma}")
    parts.append(f"Lines of code: {contract.line_count}")
    parts.append(f"Imports: {', '.join(contract.imports) or 'none'}")
    parts.append(f"State variables: {len(contract.state_variables)}")
    parts.append(f"Functions: {len(contract.functions)}")
    parts.append(f"Events: {len(contract.events)}")
    parts.append("")

    # State variables
    if contract.state_variables:
        parts.append("--- State Variables ---")
        for sv in contract.state_variables:
            const_tag = " constant" if sv.is_constant else ""
            immut_tag = " immutable" if sv.is_immutable else ""
            parts.append(f"  L{sv.line}: {sv.visibility} {sv.type_name}{const_tag}{immut_tag} {sv.name}")
        parts.append("")

    # Events
    if contract.events:
        parts.append("--- Events ---")
        for ev in contract.events:
            parts.append(f"  L{ev.line}: event {ev.name}({ev.parameters})")
        parts.append("")

    # Functions
    parts.append("--- Functions ---")
    for fn in contract.functions:
        mods = " ".join(fn.modifiers) if fn.modifiers else ""
        ret = f" returns ({fn.return_type})" if fn.return_type else ""
        parts.append(f"  [{fn.line_start}-{fn.line_end}] {fn.visibility} {fn.mutability} {mods} function {fn.name}({fn.parameters}){ret}")
    parts.append("")

    # Full source
    parts.append("--- Source Code ---")
    for i, line in enumerate(contract.lines, 1):
        parts.append(f"{i:>4} | {line}")

    return "\n".join(parts)


def build_pass1_prompt(contract: ParsedContract) -> list[dict[str, str]]:
    """
    Pass 1: Pattern detection — scan for known vulnerability patterns
    in individual functions.
    """
    context = build_context(contract)
    system = (
        "You are MiMo V2.5-Pro, an expert smart contract security auditor. "
        "Analyze the Solidity source code for known vulnerability patterns. "
        "For each finding, output a JSON object with the exact schema specified. "
        "Focus on: reentrancy, overflow/underflow, unchecked external calls, "
        "access control issues, timestamp dependence, DoS vectors, "
        "arbitrary send, delegatecall misuse, and logic errors. "
        "Be thorough — use long-chain reasoning to trace data flows and state changes."
    )
    user = (
        f"Analyze this Solidity contract for security vulnerabilities.\n\n"
        f"{context}\n\n"
        f"Return your findings as a JSON object with this structure:\n"
        f'{{"findings": [{{"category": "<one of: {", ".join(VULNERABILITY_CATEGORIES)}>", '
        f'"severity": "<critical|high|medium|low|info>", '
        f'"title": "<short title>", "description": "<detailed description>", '
        f'"line_start": <int>, "line_end": <int>, '
        f'"function_name": "<name or empty>", '
        f'"recommendation": "<fix suggestion>", '
        f'"code_snippet": "<relevant code>", '
        f'"confidence": "<low|medium|high>"}}]}}\n\n'
        f"If no vulnerabilities found, return {{\"findings\": []}}."
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def build_pass2_prompt(contract: ParsedContract, pass1_findings: list[Finding]) -> list[dict[str, str]]:
    """
    Pass 2: Cross-function analysis — examine interactions between functions,
    state dependencies, and check if pass-1 findings create compound risks.
    """
    context = build_context(contract)
    findings_context = ""
    if pass1_findings:
        findings_context = "\n\n--- Pass 1 Findings ---\n"
        for f in pass1_findings:
            findings_context += (
                f"- [{f.severity.upper()}] {f.title} (L{f.line_start}-{f.line_end}, "
                f"func: {f.function_name}, cat: {f.category})\n"
                f"  {f.description}\n"
            )

    system = (
        "You are MiMo V2.5-Pro performing cross-function security analysis. "
        "Examine how functions interact: shared state mutations, call ordering, "
        "access control across functions, and how pass-1 findings may compound. "
        "Identify cross-function vulnerabilities that single-function analysis misses."
    )
    user = (
        f"Perform cross-function security analysis on this contract.\n\n"
        f"{context}{findings_context}\n\n"
        f"Return new or updated findings as JSON:\n"
        f'{{"findings": [{{"category": "...", "severity": "...", "title": "...", '
        f'"description": "...", "line_start": 0, "line_end": 0, '
        f'"function_name": "...", "recommendation": "...", '
        f'"code_snippet": "...", "confidence": "..."}}]}}'
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def build_pass3_prompt(contract: ParsedContract, all_findings: list[Finding]) -> list[dict[str, str]]:
    """
    Pass 3: Recommendation generation — given all findings, produce
    prioritized remediation recommendations.
    """
    findings_text = ""
    for f in all_findings:
        findings_text += (
            f"- [{f.severity.upper()}] {f.title} (L{f.line_start}-{f.line_end})\n"
            f"  Category: {f.category}\n  {f.description}\n\n"
        )

    system = (
        "You are MiMo V2.5-Pro providing remediation recommendations. "
        "Given the identified vulnerabilities, provide detailed fix recommendations "
        "with corrected code snippets where possible. Prioritize by severity."
    )
    user = (
        f"Contract: {contract.contract_name} ({contract.filepath})\n\n"
        f"--- Findings ---\n{findings_text}\n"
        f"Return recommendations as JSON:\n"
        f'{{"recommendations": [{{"title": "...", "priority": 1, '
        f'"fix_description": "...", "code_example": "...", '
        f'"affected_findings": ["..."]}}]}}'
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def parse_findings_response(data: dict) -> list[Finding]:
    """Parse the structured JSON response into Finding objects."""
    findings = []
    raw = data.get("findings", [])
    if not isinstance(raw, list):
        return findings

    for item in raw:
        if not isinstance(item, dict):
            continue
        findings.append(
            Finding(
                category=item.get("category", "other"),
                severity=item.get("severity", "info"),
                title=item.get("title", "Unknown"),
                description=item.get("description", ""),
                line_start=int(item.get("line_start", 0)),
                line_end=int(item.get("line_end", 0)),
                function_name=item.get("function_name", ""),
                recommendation=item.get("recommendation", ""),
                code_snippet=item.get("code_snippet", ""),
                confidence=item.get("confidence", "medium"),
            )
        )
    return findings


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Remove duplicate findings based on dedup_key."""
    seen: dict[str, Finding] = {}
    for f in findings:
        key = f.dedup_key
        if key not in seen:
            seen[key] = f
        else:
            # Keep the one with higher severity
            existing = seen[key]
            if SEVERITIES.index(f.severity) < SEVERITIES.index(existing.severity):
                seen[key] = f
    return sorted(seen.values(), key=lambda f: SEVERITIES.index(f.severity))
