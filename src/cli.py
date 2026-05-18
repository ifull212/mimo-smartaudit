"""
cli.py — Command-line interface for mimo-smartaudit.
Usage: mimo-audit scan <file_or_dir>
"""

import os
import sys

import click

from .scanner import SolidityScanner
from .analyzer import SEVERITIES
from .auditor import Auditor
from .reporter import generate_report, report_to_file
from .platform_client import APIConfig, MiMoClient


@click.group()
@click.version_option(version="0.1.0", prog_name="mimo-audit")
def main():
    """mimo-smartaudit: AI-powered smart contract security auditor using MiMo V2.5-Pro."""
    pass


@main.command()
@click.argument("target")
@click.option("--api-key", envvar="MIMO_API_KEY", default="", help="MiMo API key")
@click.option("--api-url", envvar="MIMO_API_URL", default="https://api.xiaomimimo.com/v1/chat/completions", help="MiMo API endpoint")
@click.option("--output", "-o", default=None, help="Output report file path (default: audit_report.md)")
@click.option("--max-retries", default=3, help="Max API retries")
@click.option("--timeout", default=120, help="API request timeout in seconds")
def scan(target: str, api_key: str, api_url: str, output: str, max_retries: int, timeout: int):
    """Scan Solidity file(s) and run full audit pipeline."""
    scanner = SolidityScanner()

    # Resolve targets
    if os.path.isfile(target):
        contracts = [scanner.scan_file(target)]
    elif os.path.isdir(target):
        contracts = scanner.scan_directory(target)
    else:
        click.echo(f"Error: {target} is not a valid file or directory.", err=True)
        sys.exit(1)

    if not contracts:
        click.echo("No .sol files found.", err=True)
        sys.exit(1)

    click.echo(f"Found {len(contracts)} contract(s) to audit.")

    # Configure API client
    config = APIConfig(
        api_url=api_url,
        api_key=api_key,
        max_retries=max_retries,
        timeout=timeout,
    )
    client = MiMoClient(config)
    auditor = Auditor(client=client)

    # Run audit
    results = []
    for contract in contracts:
        click.echo(f"  Auditing: {contract.filepath} ({len(contract.functions)} functions)...")
        result = auditor.audit_contract(contract)
        results.append(result)
        click.echo(f"    Passes: {result.passes_completed}/3, Findings: {len(result.findings)}")
        if result.error:
            click.echo(f"    ⚠️  Error: {result.error}", err=True)

    # Generate report
    report = generate_report(results)
    out_path = output or "audit_report.md"
    report_to_file(report, out_path)
    click.echo(f"\nReport written to: {out_path}")

    # Summary
    total = sum(len(r.findings) for r in results)
    click.echo(f"\nSummary: {total} finding(s) across {len(results)} contract(s).")
    for sev in SEVERITIES:
        count = sum(1 for r in results for f in r.findings if f.severity == sev)
        if count:
            click.echo(f"  {sev.upper()}: {count}")

    client.close()


if __name__ == "__main__":
    main()
