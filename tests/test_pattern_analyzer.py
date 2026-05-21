"""Tests for pattern analyzer module."""
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.pattern_analyzer import PatternAnalyzer, Finding


class TestPatternAnalyzer:
    def setup_method(self):
        self.analyzer = PatternAnalyzer()
    
    def test_detects_reentrancy(self):
        source = """
        pragma solidity ^0.8.0;
        contract Vulnerable {
            function withdraw() public {
                (bool success, ) = msg.sender.call{value: 1 ether}("");
                require(success);
            }
        }
        """
        result = self.analyzer.analyze(source)
        categories = [f.category for f in result.findings]
        assert "reentrancy" in categories
    
    def test_detects_selfdestruct(self):
        source = """
        pragma solidity ^0.8.0;
        contract Dangerous {
            function kill() external {
                selfdestruct(payable(msg.sender));
            }
        }
        """
        result = self.analyzer.analyze(source)
        assert result.has_selfdestruct is True
        categories = [f.category for f in result.findings]
        assert "selfdestruct" in categories
    
    def test_detects_tx_origin(self):
        source = """
        pragma solidity ^0.8.0;
        contract Auth {
            address owner;
            function check() public view returns (bool) {
                return tx.origin == owner;
            }
        }
        """
        result = self.analyzer.analyze(source)
        categories = [f.category for f in result.findings]
        assert "tx-origin" in categories
    
    def test_detects_delegatecall(self):
        source = """
        pragma solidity ^0.8.0;
        contract Proxy {
            function forward(address impl) external {
                impl.delegatecall(msg.data);
            }
        }
        """
        result = self.analyzer.analyze(source)
        assert result.has_delegatecall is True
    
    def test_risk_score(self):
        source = """
        pragma solidity ^0.8.0;
        contract Safe {
            uint256 public value;
            function set(uint256 v) external {
                value = v;
            }
        }
        """
        result = self.analyzer.analyze(source)
        assert result.risk_score < 10
    
    def test_floating_pragma(self):
        source = """
        pragma solidity ^0.8.0;
        contract Test {}
        """
        result = self.analyzer.analyze(source)
        assert result.solidity_version == "^0.8.0"
        categories = [f.category for f in result.findings]
        assert "version" in categories
    
    def test_empty_contract(self):
        result = self.analyzer.analyze("")
        assert result.risk_score == 0
        assert len(result.findings) == 0
    
    def test_multiple_vulns(self):
        source = """
        pragma solidity ^0.8.0;
        contract MultiVuln {
            address owner;
            function dangerous() external {
                selfdestruct(payable(tx.origin));
            }
            function withdraw() external {
                msg.sender.call{value: 1 ether}("");
            }
        }
        """
        result = self.analyzer.analyze(source)
        assert len(result.findings) >= 3
        assert result.risk_score > 15
