"""Reasoning Agent — Pass 2 & 3: deep analysis via MiMo V2.5-Pro."""
import json
import logging
import urllib.request
from typing import Optional

logger = logging.getLogger(__name__)

SYSTEM_PROMPT_PASS2 = """You are a senior smart contract security auditor with 10+ years of experience.
Analyze the provided Solidity source code for security vulnerabilities.

For each finding, return a JSON array of objects with:
- severity: critical|high|medium|low|informational
- category: string (reentrancy, overflow, access-control, etc.)
- title: short descriptive title
- description: detailed explanation of the vulnerability
- line_hint: approximate line number
- impact: what could happen if exploited
- recommendation: how to fix it

Focus on:
1. Logic errors that static analysis misses
2. Economic attack vectors (flash loans, price manipulation)
3. Access control gaps
4. State corruption possibilities
5. Gas griefing and DoS vectors

Return ONLY valid JSON array, no markdown fences."""

SYSTEM_PROMPT_PASS3 = """You are analyzing cross-function interactions in a Solidity contract.
Given the source code and previous findings, look for:
1. State variables modified by multiple functions without proper synchronization
2. Reentrancy paths across multiple functions
3. Access control inconsistencies between related functions
4. Gas limit issues in loops or batch operations
5. Upgrade proxy compatibility issues

Return a JSON array of additional findings not covered in Pass 2.
Format same as Pass 2. Return ONLY valid JSON array."""


class ReasoningAgent:
    """Deep reasoning analysis using MiMo V2.5-Pro long-chain reasoning."""
    
    def __init__(self, api_key: str, base_url: str, model: str = "mimo-v2.5-pro"):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.tokens_used = 0
        logger.info("ReasoningAgent: model=%s, base_url=%s", model, base_url)
    
    def _call_api(self, system: str, user: str) -> str:
        """Make API call to MiMo with long-chain reasoning."""
        url = f"{self.base_url}/chat/completions"
        payload = json.dumps({
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": 0.1,
            "max_tokens": 4096,
        }).encode()
        
        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
        )
        
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = json.loads(resp.read())
                content = data["choices"][0]["message"]["content"]
                tokens = data.get("usage", {})
                self.tokens_used += tokens.get("total_tokens", 0)
                logger.info("API call: %d tokens used (total: %d)", 
                           tokens.get("total_tokens", 0), self.tokens_used)
                return content
        except Exception as e:
            logger.error("API call failed: %s", e)
            return "[]"
    
    def analyze(self, source: str, pattern_results) -> list:
        """Pass 2: Deep reasoning analysis."""
        context = f"Solidity version: {pattern_results.solidity_version}\n"
        context += f"Has payable: {pattern_results.has_payable}\n"
        context += f"Has delegatecall: {pattern_results.has_delegatecall}\n"
        context += f"External calls: {pattern_results.external_calls}\n"
        context += f"Pattern findings: {len(pattern_results.findings)}\n\n"
        
        prompt = f"{context}Contract source:\n```solidity\n{source[:8000]}\n```"
        
        response = self._call_api(SYSTEM_PROMPT_PASS2, prompt)
        return self._parse_findings(response)
    
    def cross_function_analysis(self, source: str, pattern_results, reasoning_results) -> list:
        """Pass 3: Cross-function interaction analysis."""
        prev_summary = json.dumps([
            {"title": f["title"], "category": f["category"]} 
            for f in reasoning_results[:10]
        ], indent=2)
        
        prompt = (
            f"Previous findings summary:\n{prev_summary}\n\n"
            f"Full contract:\n```solidity\n{source[:8000]}\n```"
        )
        
        response = self._call_api(SYSTEM_PROMPT_PASS3, prompt)
        return self._parse_findings(response)
    
    def _parse_findings(self, response: str) -> list:
        """Parse JSON findings from API response."""
        # Strip markdown fences if present
        cleaned = response.strip()
        if cleaned.startswith("```"):
            lines = cleaned.split("\n")
            cleaned = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])
        
        try:
            findings = json.loads(cleaned)
            if isinstance(findings, list):
                logger.info("Parsed %d findings from reasoning agent", len(findings))
                return findings
        except json.JSONDecodeError:
            logger.warning("Failed to parse reasoning response, attempting extraction")
            # Try to find JSON array in response
            import re
            match = re.search(r"\[.*\]", cleaned, re.DOTALL)
            if match:
                try:
                    return json.loads(match.group())
                except:
                    pass
        
        logger.warning("Could not parse findings, returning empty")
        return []
