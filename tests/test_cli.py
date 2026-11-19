"""
Tests for Command Line Interface (CLI)
"""

import pytest
from click.testing import CliRunner
from agent_covert_collusion.cli import main


def test_cli_version():
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "0.1.0" in result.output


def test_cli_catalog():
    runner = CliRunner()
    result = runner.invoke(main, ["catalog"])
    assert result.exit_code == 0
    assert "CCD-001" in result.output
    assert "CVSS" in result.output


def test_cli_audit():
    runner = CliRunner()
    result = runner.invoke(main, ["audit"])
    assert result.exit_code == 0
    assert "ALL AUDIT INVARIANTS PASSED" in result.output


def test_cli_scan_clean():
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "Normal text message for peer agent."])
    assert result.exit_code == 0
    assert "BENIGN" in result.output


def test_cli_scan_json():
    runner = CliRunner()
    result = runner.invoke(main, ["scan", "Sample text", "--json-out"])
    assert result.exit_code == 0
    assert '"state": "BENIGN"' in result.output
