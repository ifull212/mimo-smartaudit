# MiMo SmartAudit

AI-powered smart contract security auditor using multi-agent orchestration with Xiaomi MiMo V2.5-Pro long-chain reasoning.

## Overview

SmartAudit analyzes Solidity smart contracts through a **3-pass audit pipeline**:

1. **Pattern Analysis** — Static matching for 10+ known vulnerability classes (reentrancy, delegatecall, tx.origin, etc.)
2. **Deep Reasoning** — MiMo V2.5-Pro performs context-aware analysis with chain-of-thought reasoning for complex vulnerabilities
3. **Cross-Function Analysis** — Identifies state corruption, reentrancy paths, and access control inconsistencies across multiple functions

## Architecture

```
Solidity Source → Orchestrator → Pattern Analyzer (Pass 1)
                              → Reasoning Agent (Pass 2) → Report Generator
                              → Cross-Function Analyzer (Pass 3)
```

- **Orchestrator** coordinates the pipeline, manages audit history
- **Pattern Analyzer** detects known vulnerability patterns (10 rule categories)
- **Reasoning Agent** uses MiMo V2.5-Pro for deep semantic analysis
- **Report Generator** produces structured JSON and Markdown reports

## Features

- 10+ vulnerability pattern categories (reentrancy, overflow, access control, etc.)
- MiMo V2.5-Pro deep reasoning for context-aware analysis
- Cross-function interaction analysis
- Risk scoring (0-100)
- JSON and Markdown report export
- Single file or batch directory audit
- CLI and programmatic API

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Set API key
export MIMO_API_KEY="tp-your-key-here"

# Audit a contract
python scripts/run.py contracts/MyToken.sol -o report.json -m report.md

# Audit a directory
python scripts/run.py contracts/ -o audit-all.json

# Verbose mode
python scripts/run.py contracts/MyToken.sol -v
```

## API Usage

```python
from src.orchestrator import AuditOrchestrator

orchestrator = AuditOrchestrator(
    api_key="tp-your-key",
    base_url="https://token-plan-sgp.xiaomimimo.com/v1",
    model="mimo-v2.5-pro"
)

report = orchestrator.audit_file("MyToken.sol")
print(f"Findings: {report['summary']['total_findings']}")
print(f"Risk Score: {report['summary']['risk_score']}/100")
```

## Vulnerability Categories

| Category | Severity | Description |
|---|---|---|
| Reentrancy | High | External calls before state updates |
| Delegatecall | Critical | Context-dependent execution |
| Selfdestruct | Critical | Contract destruction capability |
| tx.origin | High | Phishing-vulnerable authentication |
| Timestamp Dependence | Low | Miner-manipulable timestamps |
| Unchecked Math | Medium | Arithmetic without overflow checks |
| Access Control | Low | Missing permission checks |
| Gas Limit | Medium | send/transfer gas limitations |
| Assembly | Medium | Direct storage access |
| Floating Pragma | Informational | Unlocked compiler version |

## Testing

```bash
pytest tests/ -v
```

## Tech Stack

- **Language:** Python 3.10+
- **AI Model:** Xiaomi MiMo V2.5-Pro (long-chain reasoning)
- **Pattern Engine:** Regex-based static analysis
- **Output:** JSON + Markdown reports
- **Deployment:** CLI tool, cron-compatible

## License

MIT
