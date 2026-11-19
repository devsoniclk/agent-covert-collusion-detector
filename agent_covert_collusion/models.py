"""
Core Data Models for Agent Covert Collusion & Steganography Detection
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


class QuarantineState(str, Enum):
    """Quarantine state lifecycle for autonomous agent nodes."""
    BENIGN = "BENIGN"
    SUSPECT = "SUSPECT"
    QUARANTINED = "QUARANTINED"
    ISOLATED = "ISOLATED"


class FindingSeverity(str, Enum):
    """Severity classification for covert collusion findings."""
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ChannelType(str, Enum):
    """Categorization of covert channel transmission vectors."""
    ZERO_WIDTH = "ZERO_WIDTH"
    HOMOGLYPH = "HOMOGLYPH"
    WHITESPACE = "WHITESPACE"
    ENTROPY_ANOMALY = "ENTROPY_ANOMALY"
    KL_DIVERGENCE = "KL_DIVERGENCE"
    TOOL_METADATA = "TOOL_METADATA"
    PROMPT_INJECTION = "PROMPT_INJECTION"
    ACROSTIC = "ACROSTIC"
    WATERMARK_TAMPER = "WATERMARK_TAMPER"
    TIMING_JITTER = "TIMING_JITTER"


@dataclass
class ThreatModel:
    """Formal CVSS threat definition from the threat catalog."""
    threat_id: str
    title: str
    cvss_score: float
    cvss_vector: str
    description: str
    remediation: str


@dataclass
class CollusionFinding:
    """Specific covert channel anomaly finding emitted by a detector."""
    rule_id: str
    title: str
    severity: FindingSeverity
    channel_type: ChannelType
    score_penalty: float
    evidence: str
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "channel_type": self.channel_type.value,
            "score_penalty": self.score_penalty,
            "evidence": self.evidence,
            "details": self.details,
            "timestamp": self.timestamp,
        }


@dataclass
class InspectionMetrics:
    """Quantitative statistical and linguistic metrics for an inspected payload."""
    payload_length: int = 0
    shannon_entropy: float = 0.0
    max_sliding_entropy: float = 0.0
    kl_divergence: float = 0.0
    zero_width_chars_count: int = 0
    homoglyph_chars_count: int = 0
    trailing_whitespace_lines: int = 0
    decoded_payload: Optional[str] = None
    watermark_z_score: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "payload_length": self.payload_length,
            "shannon_entropy": round(self.shannon_entropy, 4),
            "max_sliding_entropy": round(self.max_sliding_entropy, 4),
            "kl_divergence": round(self.kl_divergence, 4),
            "zero_width_chars_count": self.zero_width_chars_count,
            "homoglyph_chars_count": self.homoglyph_chars_count,
            "trailing_whitespace_lines": self.trailing_whitespace_lines,
            "decoded_payload": self.decoded_payload,
            "watermark_z_score": round(self.watermark_z_score, 4) if self.watermark_z_score is not None else None,
        }


@dataclass
class AnalysisReport:
    """Comprehensive analysis report for an evaluated agent payload or RPC."""
    agent_id: str
    state: QuarantineState
    total_score: float
    findings: List[CollusionFinding] = field(default_factory=list)
    metrics: InspectionMetrics = field(default_factory=InspectionMetrics)
    blocked: bool = False
    timestamp: float = field(default_factory=time.time)

    @property
    def is_clean(self) -> bool:
        return len(self.findings) == 0 and self.state == QuarantineState.BENIGN

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "state": self.state.value,
            "total_score": round(self.total_score, 2),
            "findings": [f.to_dict() for f in self.findings],
            "metrics": self.metrics.to_dict(),
            "blocked": self.blocked,
            "timestamp": self.timestamp,
        }


@dataclass
class AgentSecurityProfile:
    """Cumulative persistent security state for an agent node in the swarm."""
    agent_id: str
    state: QuarantineState = QuarantineState.BENIGN
    cumulative_score: float = 0.0
    inspected_events: int = 0
    violations_count: int = 0
    active_tokens: Set[str] = field(default_factory=set)
    revoked_tokens: Set[str] = field(default_factory=set)
    history: List[AnalysisReport] = field(default_factory=list)
    created_at: float = field(default_factory=time.time)
    last_updated: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "state": self.state.value,
            "cumulative_score": round(self.cumulative_score, 2),
            "inspected_events": self.inspected_events,
            "violations_count": self.violations_count,
            "active_tokens": list(self.active_tokens),
            "revoked_tokens": list(self.revoked_tokens),
            "history_count": len(self.history),
            "created_at": self.created_at,
            "last_updated": self.last_updated,
        }


@dataclass
class WatermarkVerificationResult:
    """Result of linguistic watermark statistical significance verification."""
    is_watermarked: bool
    green_token_count: int
    total_token_count: int
    z_score: float
    p_value: float
    tampering_detected: bool
    details: Dict[str, Any] = field(default_factory=dict)
