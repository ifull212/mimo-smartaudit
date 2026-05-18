"""
scanner.py — Reads .sol files, parses Solidity source, extracts functions,
state variables, events, and imports.
"""

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class SolidityFunction:
    """Represents a parsed Solidity function."""
    name: str
    visibility: str  # public, private, internal, external
    mutability: str  # view, pure, payable, nonpayable
    parameters: str
    body: str
    line_start: int
    line_end: int
    modifiers: list[str] = field(default_factory=list)
    return_type: str = ""


@dataclass
class StateVariable:
    """Represents a Solidity state variable."""
    name: str
    type_name: str
    visibility: str  # public, private, internal
    line: int
    is_constant: bool = False
    is_immutable: bool = False


@dataclass
class SolidityEvent:
    """Represents a Solidity event definition."""
    name: str
    parameters: str
    line: int


@dataclass
class ParsedContract:
    """Complete parsed representation of a Solidity file."""
    filepath: str
    source: str
    pragma: str = ""
    imports: list[str] = field(default_factory=list)
    contract_name: str = ""
    contract_type: str = "contract"  # contract, library, interface, abstract
    functions: list[SolidityFunction] = field(default_factory=list)
    state_variables: list[StateVariable] = field(default_factory=list)
    events: list[SolidityEvent] = field(default_factory=list)
    line_count: int = 0
    # Raw lines for context building
    lines: list[str] = field(default_factory=list)


class SolidityScanner:
    """Scans and parses Solidity source files."""

    FUNCTION_RE = re.compile(
        r"function\s+(\w+)\s*\(([^)]*)\)"
        r"(?:\s+(external|public|internal|private))?"
        r"(?:\s+(view|pure|payable))?"
        r"(?:\s+returns\s*\(([^)]*)\))?"
        r"(?:\s+(\w+))*"
        r"\s*\{",
        re.MULTILINE,
    )

    STATE_VAR_RE = re.compile(
        r"^\s+"
        r"(uint\d*|int\d*|bool|address|string|bytes\d*|mapping\([^)]+\)|\w+)"
        r"(?:\s+(public|private|internal|constant|immutable))*"
        r"\s+(\w+)\s*;",
        re.MULTILINE,
    )

    EVENT_RE = re.compile(
        r"event\s+(\w+)\s*\(([^)]*)\);",
        re.MULTILINE,
    )

    PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
    IMPORT_RE = re.compile(r'import\s+[^"]*"(.*?)"\s*;')
    CONTRACT_RE = re.compile(
        r"(abstract\s+)?(contract|library|interface)\s+(\w+)"
        r"(?:\s+is\s+[^{]*)?\s*\{",
        re.MULTILINE,
    )

    def scan_file(self, filepath: str) -> ParsedContract:
        """Parse a single .sol file and return structured data."""
        with open(filepath, "r") as f:
            source = f.read()
        return self.parse_source(source, filepath)

    def scan_directory(self, directory: str) -> list[ParsedContract]:
        """Scan all .sol files in a directory tree."""
        contracts = []
        for root, _dirs, files in os.walk(directory):
            for fname in sorted(files):
                if fname.endswith(".sol"):
                    path = os.path.join(root, fname)
                    try:
                        contracts.append(self.scan_file(path))
                    except Exception as e:
                        print(f"[scanner] Warning: failed to parse {path}: {e}")
        return contracts

    def parse_source(self, source: str, filepath: str = "<inline>") -> ParsedContract:
        """Parse Solidity source code into a ParsedContract."""
        lines = source.splitlines()
        contract = ParsedContract(
            filepath=filepath,
            source=source,
            line_count=len(lines),
            lines=lines,
        )

        # Pragma
        m = self.PRAGMA_RE.search(source)
        if m:
            contract.pragma = m.group(1).strip()

        # Imports
        contract.imports = self.IMPORT_RE.findall(source)

        # Contract declaration
        m = self.CONTRACT_RE.search(source)
        if m:
            contract.contract_type = (m.group(2) or "contract").strip()
            contract.contract_name = m.group(3)

        # Functions
        contract.functions = self._extract_functions(source, lines)
        contract.state_variables = self._extract_state_variables(source, lines)
        contract.events = self._extract_events(source, lines)

        return contract

    def _extract_functions(self, source: str, lines: list[str]) -> list[SolidityFunction]:
        """Extract all function definitions with their bodies."""
        functions = []
        i = 0
        while i < len(lines):
            line = lines[i]
            m = re.search(
                r"function\s+(\w+)\s*\(([^)]*)\)"
                r"(?:\s+(external|public|internal|private))?"
                r"(?:\s+(view|pure|payable))?"
                r"(?:\s+returns\s*\(([^)]*)\))?"
                r"\s*\{",
                line,
            )
            if m:
                name = m.group(1)
                params = m.group(2) or ""
                visibility = m.group(3) or "internal"
                mutability = m.group(4) or "nonpayable"
                ret = m.group(5) or ""

                # Extract modifiers from the function signature
                modifiers = []
                mod_match = re.findall(r"(?:modifier\s+|override|virtual)", line)

                # Find function body by brace matching
                brace_count = 0
                body_lines = []
                start_line = i + 1  # 1-indexed
                j = i
                while j < len(lines):
                    for ch in lines[j]:
                        if ch == "{":
                            brace_count += 1
                        elif ch == "}":
                            brace_count -= 1
                    body_lines.append(lines[j])
                    if brace_count == 0:
                        break
                    j += 1

                func = SolidityFunction(
                    name=name,
                    visibility=visibility,
                    mutability=mutability,
                    parameters=params,
                    body="\n".join(body_lines),
                    line_start=start_line,
                    line_end=j + 1,  # 1-indexed
                    modifiers=modifiers,
                    return_type=ret,
                )
                functions.append(func)
                i = j + 1
            else:
                i += 1
        return functions

    def _extract_state_variables(self, source: str, lines: list[str]) -> list[StateVariable]:
        """Extract state variable declarations."""
        variables = []
        for idx, line in enumerate(lines):
            stripped = line.strip()
            # Skip lines inside functions (simple heuristic: skip if indented > 2 levels)
            if stripped.startswith("//") or stripped.startswith("/*"):
                continue
            # Skip lines that are clearly inside function bodies or control flow
            if stripped.startswith("return ") or stripped.startswith("if ") or stripped.startswith("for "):
                continue
            # Look for state variable patterns (not inside functions)
            m = re.match(
                r"(uint\d*|int\d*|bool|address|string|bytes\d*|mapping\([^)]+\)|[\w]+)"
                r"(?:\s+(public|private|internal))?"
                r"(?:\s+(constant|immutable))?"
                r"\s+(\w+)\s*;",
                stripped,
            )
            if m:
                type_name = m.group(1)
                visibility = m.group(2) or "internal"
                modifier = m.group(3) or ""
                name = m.group(4)
                variables.append(
                    StateVariable(
                        name=name,
                        type_name=type_name,
                        visibility=visibility,
                        line=idx + 1,
                        is_constant=modifier == "constant",
                        is_immutable=modifier == "immutable",
                    )
                )
        return variables

    def _extract_events(self, source: str, lines: list[str]) -> list[SolidityEvent]:
        """Extract event definitions."""
        events = []
        for idx, line in enumerate(lines):
            m = re.search(r"event\s+(\w+)\s*\(([^)]*)\)", line)
            if m:
                events.append(
                    SolidityEvent(
                        name=m.group(1),
                        parameters=m.group(2).strip(),
                        line=idx + 1,
                    )
                )
        return events
