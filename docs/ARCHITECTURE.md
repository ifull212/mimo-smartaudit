# Architecture

## 3-Pass Audit Pipeline

### Pass 1: Pattern Analysis
Static regex-based matching against 10+ vulnerability rule categories.
Fast (<1s), catches ~60% of common issues.

### Pass 2: Deep Reasoning (MiMo V2.5-Pro)
Full contract source sent to MiMo with structured prompt.
Long-chain reasoning analyzes:
- Logic errors that pattern matching misses
- Economic attack vectors (flash loans, price manipulation)
- State corruption possibilities
- Gas griefing and DoS vectors

### Pass 3: Cross-Function Analysis
MiMo analyzes function interactions:
- State variables modified by multiple functions
- Reentrancy paths across functions
- Access control inconsistencies
- Gas limit issues in loops

## Data Flow

```
Contract Source (.sol)
    ↓
Orchestrator.audit()
    ├── Pass 1: PatternAnalyzer.analyze()
    │   └── PatternResult (findings, risk_score, features)
    ├── Pass 2: ReasoningAgent.analyze()
    │   └── [Finding] (JSON from MiMo)
    ├── Pass 3: ReasoningAgent.cross_function_analysis()
    │   └── [Finding] (JSON from MiMo)
    ↓
ReportGenerator.generate()
    ├── JSON report
    └── Markdown report
```

## MiMo Integration

- **Endpoint:** `https://token-plan-sgp.xiaomimimo.com/v1/chat/completions`
- **Model:** `mimo-v2.5-pro` (supports tool_calls, JSON mode, reasoning_content)
- **Temperature:** 0.1 (deterministic for security analysis)
- **Max tokens:** 4096 per pass
- **Structured prompts** with JSON output format for reliable parsing

## Risk Scoring

Formula: `sum(severity_weight * count)` capped at 100
- Critical: 10 points
- High: 7 points
- Medium: 4 points
- Low: 1 point
- Informational: 0 points
