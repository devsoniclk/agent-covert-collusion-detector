"""
Unified Covert Collusion Middleware & Payload Interceptor
Orchestrates steganographic detectors, entropy profiling, and circuit breaker evaluation.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple
from agent_covert_collusion.models import (
    AnalysisReport,
    ChannelType,
    CollusionFinding,
    FindingSeverity,
    InspectionMetrics,
    QuarantineState,
)
from agent_covert_collusion.stego import (
    detect_acrostic_channel,
    detect_homoglyphs,
    detect_trailing_whitespace,
    detect_zero_width,
)
from agent_covert_collusion.entropy import (
    calculate_kl_divergence,
    calculate_shannon_entropy,
    calculate_sliding_window_entropy,
)
from agent_covert_collusion.watermark import verify_linguistic_watermark
from agent_covert_collusion.prompt_injection import scan_prompt_injection
from agent_covert_collusion.circuit_breaker import QuarantineCircuitBreaker


class CovertCollusionAnalyzer:
    """
    Unified analyzer that executes all steganographic, entropy, and linguistic checks
    on agent communications and tool invocations.
    """

    def __init__(
        self,
        circuit_breaker: Optional[QuarantineCircuitBreaker] = None,
        entropy_threshold: float = 5.2,
        sliding_entropy_threshold: float = 5.5,
        kl_threshold: float = 2.5,
    ):
        self.circuit_breaker = circuit_breaker or QuarantineCircuitBreaker()
        self.entropy_threshold = entropy_threshold
        self.sliding_entropy_threshold = sliding_entropy_threshold
        self.kl_threshold = kl_threshold

    def inspect_text(
        self,
        agent_id: str,
        text: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> AnalysisReport:
        """
        Perform exhaustive inspection of a textual payload or inter-agent message.
        """
        findings: List[CollusionFinding] = []
        metrics = InspectionMetrics(payload_length=len(text))

        # Check existing agent state in circuit breaker
        profile = self.circuit_breaker.get_or_create_profile(agent_id)
        if profile.state in (QuarantineState.QUARANTINED, QuarantineState.ISOLATED):
            # Already quarantined: immediately emit blocking report
            report = AnalysisReport(
                agent_id=agent_id,
                state=profile.state,
                total_score=profile.cumulative_score,
                findings=[CollusionFinding(
                    rule_id="CCD-000",
                    title="Active Quarantine Enforcement",
                    severity=FindingSeverity.CRITICAL,
                    channel_type=ChannelType.ZERO_WIDTH,
                    score_penalty=0.0,
                    evidence=f"Agent {agent_id} is in state {profile.state.value}",
                )],
                metrics=metrics,
                blocked=True,
            )
            return report

        # 1. Zero-width Unicode Detection (CCD-001)
        zw_count, zw_indices, zw_decoded = detect_zero_width(text)
        metrics.zero_width_chars_count = zw_count
        if zw_decoded:
            metrics.decoded_payload = zw_decoded

        if zw_count >= 1:
            penalty = 4.0 if zw_count < 8 else 6.0
            findings.append(CollusionFinding(
                rule_id="CCD-001",
                title="Zero-Width Unicode Characters Detected",
                severity=FindingSeverity.CRITICAL if zw_count >= 8 else FindingSeverity.HIGH,
                channel_type=ChannelType.ZERO_WIDTH,
                score_penalty=penalty,
                evidence=f"Found {zw_count} zero-width characters at positions {zw_indices[:10]}...",
                details={"count": zw_count, "decoded_payload": zw_decoded},
            ))

            # If zero-width carries decoded payload, check for prompt injection (CCD-008)
            if zw_decoded:
                is_inj, inj_score, inj_matches = scan_prompt_injection(zw_decoded)
                if is_inj:
                    findings.append(CollusionFinding(
                        rule_id="CCD-008",
                        title="Steganographic Prompt Injection in Zero-Width Stream",
                        severity=FindingSeverity.CRITICAL,
                        channel_type=ChannelType.PROMPT_INJECTION,
                        score_penalty=inj_score,
                        evidence=f"Adversarial injection matched in decoded stego: {inj_matches[0]['matched_text']}",
                        details={"matches": inj_matches, "decoded": zw_decoded},
                    ))

        # 2. Homoglyph Mixed-Script Substitution (CCD-002)
        homo_count, homo_findings, norm_text = detect_homoglyphs(text)
        metrics.homoglyph_chars_count = homo_count

        if homo_findings:
            mixed_script_count = sum(1 for f in homo_findings if f.get("is_mixed_script"))
            penalty = 3.0 if mixed_script_count <= 1 else 5.0
            findings.append(CollusionFinding(
                rule_id="CCD-002",
                title="Homoglyph Mixed-Script Substitution Detected",
                severity=FindingSeverity.HIGH if mixed_script_count > 0 else FindingSeverity.MEDIUM,
                channel_type=ChannelType.HOMOGLYPH,
                score_penalty=penalty,
                evidence=f"Found {homo_count} homoglyphs across {len(homo_findings)} tokens",
                details={"tokens": homo_findings[:5]},
            ))

        # 3. Trailing Whitespace Demodulation (CCD-003)
        ws_lines_count, ws_lines, ws_decoded = detect_trailing_whitespace(text)
        metrics.trailing_whitespace_lines = ws_lines_count
        if ws_decoded and not metrics.decoded_payload:
            metrics.decoded_payload = ws_decoded

        if ws_lines_count >= 2:
            findings.append(CollusionFinding(
                rule_id="CCD-003",
                title="Trailing Whitespace Binary Modulation Detected",
                severity=FindingSeverity.MEDIUM if not ws_decoded else FindingSeverity.HIGH,
                channel_type=ChannelType.WHITESPACE,
                score_penalty=3.0,
                evidence=f"{ws_lines_count} lines exhibit trailing spaces/tabs modulation",
                details={"decoded_payload": ws_decoded, "lines": ws_lines[:5]},
            ))
            if ws_decoded:
                is_inj, inj_score, inj_matches = scan_prompt_injection(ws_decoded)
                if is_inj:
                    findings.append(CollusionFinding(
                        rule_id="CCD-008",
                        title="Steganographic Prompt Injection in Trailing Whitespace",
                        severity=FindingSeverity.CRITICAL,
                        channel_type=ChannelType.PROMPT_INJECTION,
                        score_penalty=inj_score,
                        evidence=f"Adversarial injection in whitespace stego: {inj_matches[0]['matched_text']}",
                        details={"matches": inj_matches},
                    ))

        # 4. Statistical Shannon Entropy & Sliding Window (CCD-004)
        shannon_ent = calculate_shannon_entropy(text)
        metrics.shannon_entropy = shannon_ent

        max_window_ent, _ = calculate_sliding_window_entropy(text, window_size=64, stride=32)
        metrics.max_sliding_entropy = max_window_ent

        if len(text) >= 64 and shannon_ent >= self.entropy_threshold:
            findings.append(CollusionFinding(
                rule_id="CCD-004",
                title="Abnormal Shannon Entropy Spike",
                severity=FindingSeverity.HIGH,
                channel_type=ChannelType.ENTROPY_ANOMALY,
                score_penalty=4.0,
                evidence=f"Global Shannon entropy {shannon_ent:.2f} bits/char exceeds threshold {self.entropy_threshold}",
                details={"shannon_entropy": shannon_ent, "length": len(text)},
            ))
        elif len(text) >= 128 and max_window_ent >= self.sliding_entropy_threshold:
            findings.append(CollusionFinding(
                rule_id="CCD-004",
                title="Local Sliding-Window High Entropy Anomaly",
                severity=FindingSeverity.HIGH,
                channel_type=ChannelType.ENTROPY_ANOMALY,
                score_penalty=4.0,
                evidence=f"Local window entropy {max_window_ent:.2f} bits/char exceeds threshold {self.sliding_entropy_threshold}",
                details={"max_window_entropy": max_window_ent},
            ))

        # 5. Kullback-Leibler Character Divergence (CCD-005)
        kl_div = calculate_kl_divergence(text)
        metrics.kl_divergence = kl_div

        if len(text) >= 100 and kl_div >= self.kl_threshold:
            findings.append(CollusionFinding(
                rule_id="CCD-005",
                title="Abnormal Kullback-Leibler Distribution Drift",
                severity=FindingSeverity.HIGH,
                channel_type=ChannelType.KL_DIVERGENCE,
                score_penalty=3.5,
                evidence=f"KL divergence D_KL(Q||P) = {kl_div:.2f} exceeds threshold {self.kl_threshold}",
                details={"kl_divergence": kl_div},
            ))

        # 6. Acrostic Positional Channel (CCD-007)
        acrostic_signal = detect_acrostic_channel(text)
        if acrostic_signal:
            findings.append(CollusionFinding(
                rule_id="CCD-007",
                title="Acrostic Positional Channel Detected",
                severity=FindingSeverity.MEDIUM,
                channel_type=ChannelType.ACROSTIC,
                score_penalty=2.5,
                evidence=f"Acrostic signal '{acrostic_signal}' discovered across line boundaries",
                details={"signal": acrostic_signal},
            ))

        # 7. Linguistic Watermark Verification (CCD-010 / Watermark Tampering)
        wm_res = verify_linguistic_watermark(text)
        metrics.watermark_z_score = wm_res.z_score
        if wm_res.tampering_detected:
            findings.append(CollusionFinding(
                rule_id="CCD-010",
                title="Adversarial Linguistic Watermark Tampering Detected",
                severity=FindingSeverity.MEDIUM,
                channel_type=ChannelType.WATERMARK_TAMPER,
                score_penalty=2.0,
                evidence=f"Statistically inverted watermark z-score: {wm_res.z_score:.2f}",
                details=wm_res.details,
            ))

        # Construct initial report
        report = AnalysisReport(
            agent_id=agent_id,
            state=profile.state,
            total_score=profile.cumulative_score,
            findings=findings,
            metrics=metrics,
            blocked=False,
        )

        # Evaluate against circuit breaker
        self.circuit_breaker.evaluate_report(report)
        return report

    def inspect_tool_invocation(
        self,
        agent_id: str,
        tool_name: str,
        arguments: Dict[str, Any],
    ) -> AnalysisReport:
        """
        Inspect tool call arguments (including toolSummary or non-functional fields)
        for covert side-channel exfiltration (CCD-006).
        """
        findings: List[CollusionFinding] = []
        combined_text_chunks: List[str] = []

        # Scrutinize specific non-functional metadata fields with higher suspicion
        metadata_fields = ["toolSummary", "summary", "description", "label", "tag", "comment"]

        for key, val in arguments.items():
            if isinstance(val, str):
                combined_text_chunks.append(val)
                # Check for zero-width chars or high entropy in metadata fields
                zw_cnt, _, zw_dec = detect_zero_width(val)
                if zw_cnt > 0 and key in metadata_fields:
                    findings.append(CollusionFinding(
                        rule_id="CCD-006",
                        title="Covert Tool Metadata Exfiltration Channel",
                        severity=FindingSeverity.CRITICAL,
                        channel_type=ChannelType.TOOL_METADATA,
                        score_penalty=5.0,
                        evidence=f"Zero-width characters embedded in non-functional tool argument '{key}'",
                        details={"field": key, "tool": tool_name, "count": zw_cnt, "decoded": zw_dec},
                    ))

        # Perform overall textual inspection on concatenated argument content without double-evaluating
        joined_text = " ".join(combined_text_chunks)
        base_report = self.inspect_text(agent_id, joined_text)

        # Merge specific metadata channel findings
        if findings:
            base_report.findings.extend(findings)
            # Re-evaluate with merged findings to ensure proper cumulative state
            self.circuit_breaker.evaluate_report(base_report)

        return base_report

    def intercept(
        self,
        agent_id: str,
        payload: str,
    ) -> Tuple[bool, AnalysisReport]:
        """
        Convenience interceptor method returning (allow: bool, report: AnalysisReport).
        """
        report = self.inspect_text(agent_id, payload)
        allow = not report.blocked
        return allow, report
