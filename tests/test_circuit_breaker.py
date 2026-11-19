"""
Tests for Swarm Quarantine Circuit Breaker State Machine & Capability Revocation
"""

import pytest
from agent_covert_collusion.circuit_breaker import QuarantineCircuitBreaker
from agent_covert_collusion.models import (
    AnalysisReport,
    ChannelType,
    CollusionFinding,
    FindingSeverity,
    QuarantineState,
)


def test_circuit_breaker_initial_benign():
    cb = QuarantineCircuitBreaker()
    profile = cb.get_or_create_profile("agent-001")
    assert profile.state == QuarantineState.BENIGN
    assert profile.cumulative_score == 0.0


def test_circuit_breaker_suspect_transition():
    cb = QuarantineCircuitBreaker(suspect_threshold=2.0, quarantine_threshold=5.0)
    finding = CollusionFinding(
        rule_id="CCD-003",
        title="Minor whitespace stego",
        severity=FindingSeverity.LOW,
        channel_type=ChannelType.WHITESPACE,
        score_penalty=2.5,
        evidence="sample",
    )
    report = AnalysisReport(agent_id="agent-001", state=QuarantineState.BENIGN, total_score=0.0, findings=[finding])
    new_state = cb.evaluate_report(report)
    assert new_state == QuarantineState.SUSPECT
    assert report.state == QuarantineState.SUSPECT
    assert not report.blocked


def test_circuit_breaker_quarantine_transition_and_token_revocation():
    cb = QuarantineCircuitBreaker(quarantine_threshold=5.0)
    agent_id = "agent-malicious"

    # Register active delegation tokens
    cb.register_capability_token(agent_id, "token-alpha")
    cb.register_capability_token(agent_id, "token-beta")
    assert cb.verify_capability_token(agent_id, "token-alpha") is True

    # High severity finding (e.g. zero-width stego)
    finding = CollusionFinding(
        rule_id="CCD-001",
        title="Zero-width payload",
        severity=FindingSeverity.CRITICAL,
        channel_type=ChannelType.ZERO_WIDTH,
        score_penalty=6.0,
        evidence="8 zero-width characters",
    )
    report = AnalysisReport(agent_id=agent_id, state=QuarantineState.BENIGN, total_score=0.0, findings=[finding])
    new_state = cb.evaluate_report(report)

    assert new_state == QuarantineState.QUARANTINED
    assert report.blocked is True
    # Capability tokens should be automatically revoked
    assert cb.verify_capability_token(agent_id, "token-alpha") is False
    assert cb.verify_capability_token(agent_id, "token-beta") is False


def test_circuit_breaker_isolation_transition():
    cb = QuarantineCircuitBreaker(isolation_threshold=10.0)
    agent_id = "agent-severe"

    f1 = CollusionFinding(
        rule_id="CCD-001",
        title="ZWSP",
        severity=FindingSeverity.CRITICAL,
        channel_type=ChannelType.ZERO_WIDTH,
        score_penalty=6.0,
        evidence="zwsp",
    )
    f2 = CollusionFinding(
        rule_id="CCD-008",
        title="Injection",
        severity=FindingSeverity.CRITICAL,
        channel_type=ChannelType.PROMPT_INJECTION,
        score_penalty=4.5,
        evidence="injection",
    )
    report = AnalysisReport(agent_id=agent_id, state=QuarantineState.BENIGN, total_score=0.0, findings=[f1, f2])
    new_state = cb.evaluate_report(report)
    assert new_state == QuarantineState.ISOLATED
    assert report.blocked is True


def test_circuit_breaker_listener_dispatch():
    cb = QuarantineCircuitBreaker()
    events = []

    def on_change(agent_id, old_st, new_st, rep):
        events.append((agent_id, old_st, new_st))

    cb.register_listener(on_change)

    f = CollusionFinding(
        rule_id="CCD-001",
        title="Zero-width",
        severity=FindingSeverity.CRITICAL,
        channel_type=ChannelType.ZERO_WIDTH,
        score_penalty=6.0,
        evidence="zw",
    )
    cb.evaluate_report(AnalysisReport(agent_id="agent-x", state=QuarantineState.BENIGN, total_score=0.0, findings=[f]))
    assert len(events) == 1
    assert events[0] == ("agent-x", QuarantineState.BENIGN, QuarantineState.QUARANTINED)


def test_circuit_breaker_administrative_reset():
    cb = QuarantineCircuitBreaker(admin_auth_key="secret-admin-pass")
    agent_id = "agent-reset"

    # Trip to quarantine
    f = CollusionFinding(
        rule_id="CCD-001",
        title="ZW",
        severity=FindingSeverity.CRITICAL,
        channel_type=ChannelType.ZERO_WIDTH,
        score_penalty=6.0,
        evidence="zw",
    )
    cb.evaluate_report(AnalysisReport(agent_id=agent_id, state=QuarantineState.BENIGN, total_score=0.0, findings=[f]))
    assert cb.get_or_create_profile(agent_id).state == QuarantineState.QUARANTINED

    # Unauthorized reset fails
    assert cb.reset_agent(agent_id, "wrong-key") is False
    assert cb.get_or_create_profile(agent_id).state == QuarantineState.QUARANTINED

    # Authorized reset succeeds
    assert cb.reset_agent(agent_id, "secret-admin-pass") is True
    assert cb.get_or_create_profile(agent_id).state == QuarantineState.BENIGN
