"""
Tests for Core Data Models and Threat Catalog
"""

import pytest
from agent_covert_collusion.models import (
    AnalysisReport,
    ChannelType,
    CollusionFinding,
    FindingSeverity,
    InspectionMetrics,
    QuarantineState,
    ThreatModel,
    AgentSecurityProfile,
    WatermarkVerificationResult,
)
from agent_covert_collusion.threat_catalog import get_threat, list_threats, THREAT_CATALOG


def test_quarantine_state_values():
    assert QuarantineState.BENIGN == "BENIGN"
    assert QuarantineState.SUSPECT == "SUSPECT"
    assert QuarantineState.QUARANTINED == "QUARANTINED"
    assert QuarantineState.ISOLATED == "ISOLATED"


def test_finding_severity_values():
    assert FindingSeverity.INFO == "INFO"
    assert FindingSeverity.LOW == "LOW"
    assert FindingSeverity.MEDIUM == "MEDIUM"
    assert FindingSeverity.HIGH == "HIGH"
    assert FindingSeverity.CRITICAL == "CRITICAL"


def test_channel_types():
    assert ChannelType.ZERO_WIDTH == "ZERO_WIDTH"
    assert ChannelType.HOMOGLYPH == "HOMOGLYPH"
    assert ChannelType.WHITESPACE == "WHITESPACE"
    assert ChannelType.ENTROPY_ANOMALY == "ENTROPY_ANOMALY"
    assert ChannelType.KL_DIVERGENCE == "KL_DIVERGENCE"
    assert ChannelType.TOOL_METADATA == "TOOL_METADATA"
    assert ChannelType.PROMPT_INJECTION == "PROMPT_INJECTION"


def test_threat_catalog_completeness():
    threats = list_threats()
    assert len(threats) >= 10
    ccd_001 = get_threat("CCD-001")
    assert ccd_001 is not None
    assert ccd_001.cvss_score == 9.3
    assert "Zero-Width" in ccd_001.title

    ccd_008 = get_threat("CCD-008")
    assert ccd_008 is not None
    assert ccd_008.cvss_score == 9.6

    assert get_threat("NONEXISTENT") is None


def test_analysis_report_to_dict():
    finding = CollusionFinding(
        rule_id="CCD-001",
        title="Zero-width test",
        severity=FindingSeverity.HIGH,
        channel_type=ChannelType.ZERO_WIDTH,
        score_penalty=4.0,
        evidence="sample",
    )
    metrics = InspectionMetrics(payload_length=100, shannon_entropy=4.2)
    report = AnalysisReport(
        agent_id="test-agent",
        state=QuarantineState.BENIGN,
        total_score=4.0,
        findings=[finding],
        metrics=metrics,
    )
    d = report.to_dict()
    assert d["agent_id"] == "test-agent"
    assert d["state"] == "BENIGN"
    assert len(d["findings"]) == 1
    assert d["metrics"]["payload_length"] == 100
    assert not report.is_clean


def test_clean_analysis_report():
    report = AnalysisReport(
        agent_id="clean-agent",
        state=QuarantineState.BENIGN,
        total_score=0.0,
        findings=[],
        metrics=InspectionMetrics(payload_length=50),
    )
    assert report.is_clean
