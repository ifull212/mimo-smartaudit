"""Orchestrator — coordinates the 3-pass audit pipeline."""
import json
import logging
import time
from pathlib import Path
from typing import Optional

from .pattern_analyzer import PatternAnalyzer
from .reasoning_agent import ReasoningAgent
from .report_generator import ReportGenerator

logger = logging.getLogger(__name__)


class AuditOrchestrator:
    """Main coordinator for the smart contract audit pipeline.
    
    Pipeline: Contract Source → Pattern Analyzer → Reasoning Agent → Report
    - Pass 1: Pattern matching for known vulnerability classes
    - Pass 2: Deep reasoning via MiMo V2.5-Pro for context-aware analysis
    - Pass 3: Cross-function interaction and state dependency analysis
    """
    
    def __init__(self, api_key: str, base_url: str, model: str = "mimo-v2.5-pro"):
        self.pattern_analyzer = PatternAnalyzer()
        self.reasoning_agent = ReasoningAgent(api_key, base_url, model)
        self.report_generator = ReportGenerator()
        self.audit_history = []
        logger.info("AuditOrchestrator initialized with model=%s", model)
    
    def audit(self, contract_source: str, contract_name: str = "Unknown") -> dict:
        """Run full 3-pass audit on a Solidity contract."""
        start_time = time.time()
        logger.info("Starting audit for contract: %s (%d bytes)", contract_name, len(contract_source))
        
        # Pass 1: Pattern analysis
        logger.info("Pass 1/3: Pattern analysis")
        pattern_results = self.pattern_analyzer.analyze(contract_source)
        
        # Pass 2: Deep reasoning
        logger.info("Pass 2/3: Deep reasoning analysis")
        reasoning_results = self.reasoning_agent.analyze(contract_source, pattern_results)
        
        # Pass 3: Cross-function analysis
        logger.info("Pass 3/3: Cross-function interaction analysis")
        cross_results = self.reasoning_agent.cross_function_analysis(
            contract_source, pattern_results, reasoning_results
        )
        
        # Generate report
        elapsed = time.time() - start_time
        report = self.report_generator.generate(
            contract_name=contract_name,
            pattern_results=pattern_results,
            reasoning_results=reasoning_results,
            cross_results=cross_results,
            elapsed_seconds=elapsed,
        )
        
        self.audit_history.append({
            "contract": contract_name,
            "timestamp": time.time(),
            "findings": report["summary"]["total_findings"],
            "critical": report["summary"]["critical"],
            "high": report["summary"]["high"],
            "elapsed": elapsed,
        })
        
        logger.info("Audit complete: %d findings in %.1fs", 
                     report["summary"]["total_findings"], elapsed)
        return report
    
    def audit_file(self, filepath: str) -> dict:
        """Audit a Solidity file from disk."""
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"Contract not found: {filepath}")
        source = path.read_text()
        return self.audit(source, contract_name=path.stem)
    
    def audit_directory(self, dirpath: str) -> list:
        """Audit all .sol files in a directory."""
        results = []
        for sol_file in Path(dirpath).glob("**/*.sol"):
            logger.info("Found contract: %s", sol_file)
            results.append(self.audit_file(str(sol_file)))
        return results
