#!/usr/bin/env python3
"""CLI entry point for MiMo SmartAudit."""
import argparse
import json
import logging
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.orchestrator import AuditOrchestrator
from src.report_generator import ReportGenerator


def main():
    parser = argparse.ArgumentParser(description="MiMo SmartAudit — AI Smart Contract Auditor")
    parser.add_argument("target", help="Solidity file or directory to audit")
    parser.add_argument("--api-key", default=os.environ.get("MIMO_API_KEY", ""), help="MiMo API key")
    parser.add_argument("--base-url", default="https://token-plan-sgp.xiaomimimo.com/v1", help="API base URL")
    parser.add_argument("--model", default="mimo-v2.5-pro", help="Model name")
    parser.add_argument("--output", "-o", help="Output file (JSON)")
    parser.add_argument("--markdown", "-m", help="Output file (Markdown)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose logging")
    args = parser.parse_args()
    
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    
    if not args.api_key:
        print("Error: Set MIMO_API_KEY env var or pass --api-key", file=sys.stderr)
        sys.exit(1)
    
    orchestrator = AuditOrchestrator(args.api_key, args.base_url, args.model)
    reporter = ReportGenerator()
    
    target = Path(args.target)
    if target.is_file():
        report = orchestrator.audit_file(str(target))
    elif target.is_dir():
        results = orchestrator.audit_directory(str(target))
        # Merge reports
        all_findings = []
        for r in results:
            all_findings.extend(r["findings"])
        report = results[0] if results else {"contract": "none", "findings": [], "summary": {"total_findings": 0}}
        report["findings"] = all_findings
        report["summary"]["total_findings"] = len(all_findings)
    else:
        print(f"Error: {target} not found", file=sys.stderr)
        sys.exit(1)
    
    # Output
    print(json.dumps(report["summary"], indent=2))
    
    if args.output:
        reporter.to_json(report, args.output)
        print(f"\nJSON report saved to {args.output}")
    
    if args.markdown:
        md = reporter.to_markdown(report)
        Path(args.markdown).write_text(md)
        print(f"Markdown report saved to {args.markdown}")


if __name__ == "__main__":
    main()
