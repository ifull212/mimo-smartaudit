# MiMo SmartAudit

**AI-powered smart contract security auditor using Xiaomi MiMo V2.5-Pro long-chain reasoning.**

## Architecture

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│   scanner.py │────▶│  analyzer.py │────▶│  auditor.py  │────▶│ reporter.py  │
│              │     │              │     │              │     │              │
│ • Parse .sol │     │ • Build      │     │ • Pass 1:    │     │ • Markdown   │
│ • Extract    │     │   context    │     │   patterns   │     │   report     │
│   functions  │     │ • Create     │     │ • Pass 2:    │     │ • Severity   │
│ • State vars │     │   prompts    │     │   cross-func │     │   summary    │
│ • Events     │     │ • Dedup      │     │ • Pass 3:    │     │ • Recs       │
│ • Imports    │     │   findings   │     │   remediate  │     │              │
└──────────────┘     └──────────────┘     └──────┬───────┘     └──────────────┘
                                                  │
                                           ┌──────▼───────┐
                                           │   platform   │
                                           │   _client.py │
                                           │              │
                                           │ • MiMo API   │
                                           │ • Retry      │
                                           │ • Rate limit │
                                           │ • JSON parse │
                                           └──────────────┘
```

## Multi-Pass Audit Pipeline

1. **Pass 1 — Pattern Detection**: Individual function analysis for known vulnerability patterns (reentrancy, overflow, unchecked calls, access control, etc.)
2. **Pass 2 — Cross-Function Analysis**: Examines state dependencies, call ordering, and compound risks across functions
3. **Pass 3 — Recommendation Generation**: Produces prioritized remediation suggestions with corrected code

## Installation

```bash
# Clone and install
git clone <repo-url>
cd mimo-smartaudit
pip install -e ".[dev]"

# Set API key
export MIMO_API_KEY="your-api-key-here"
```

## Usage

### Scan a single file
```bash
mimo-audit scan contracts/MyContract.sol
```

### Scan a directory
```bash
mimo-audit scan contracts/
```

### Custom output path
```bash
mimo-audit scan contracts/MyContract.sol -o my_report.md
```

### Use without API key (offline testing)
The scanner and prompt builder work without an API key:
```python
from src.scanner import SolidityScanner
from src.analyzer import build_context, build_pass1_prompt

scanner = SolidityScanner()
contract = scanner.scan_file("examples/VulnerableBank.sol")
context = build_context(contract)
print(context)
```

## CLI Options

| Option | Env Variable | Default | Description |
|--------|-------------|---------|-------------|
| `--api-key` | `MIMO_API_KEY` | — | MiMo API key |
| `--api-url` | `MIMO_API_URL` | `https://api.xiaomimimo.com/v1/chat/completions` | API endpoint |
| `--output` / `-o` | — | `audit_report.md` | Report output path |
| `--max-retries` | — | `3` | Max API retries |
| `--timeout` | — | `120` | Request timeout (seconds) |

## Finding Severities

- 🔴 **Critical** — Funds at immediate risk
- 🟠 **High** — Exploitable under certain conditions
- 🟡 **Medium** — Security concern, not immediately exploitable
- 🔵 **Low** — Minor issue or best practice violation
- ℹ️ **Info** — Informational, gas optimization, style

## Running Tests

```bash
pytest -v
```

## Project Structure

```
mimo-smartaudit/
├── src/
│   ├── __init__.py
│   ├── cli.py              # CLI entry point
│   ├── scanner.py          # Solidity parser
│   ├── analyzer.py         # Prompt builder & finding model
│   ├── auditor.py          # Multi-pass audit orchestrator
│   ├── reporter.py         # Markdown report generator
│   └── platform_client.py  # MiMo API client
├── tests/
│   └── test_audit.py       # Test suite
├── examples/
│   ├── VulnerableBank.sol  # Reentrancy + access control bugs
│   └── UnsafeToken.sol     # Unchecked calls + mint bugs
├── pyproject.toml
├── LICENSE
└── README.md
```

## License

MIT
