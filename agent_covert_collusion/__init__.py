"""
Agent Covert Collusion Detector
Multi-Agent Covert Channel Analysis, Steganographic Prompt Injection Detection & Automated Quarantine Circuit Breakers
"""

from agent_covert_collusion.models import (
    AnalysisReport,
    ChannelType,
    CollusionFinding,
    FindingSeverity,
    InspectionMetrics,
    QuarantineState,
    ThreatModel,
    WatermarkVerificationResult,
)
from agent_covert_collusion.threat_catalog import (
    THREAT_CATALOG,
    get_threat,
    list_threats,
)
from agent_covert_collusion.stego import (
    detect_acrostic_channel,
    detect_homoglyphs,
    detect_trailing_whitespace,
    detect_zero_width,
    encode_homoglyphs,
    encode_trailing_whitespace,
    encode_zero_width_binary,
    strip_zero_width,
)
from agent_covert_collusion.entropy import (
    calculate_kl_divergence,
    calculate_shannon_entropy,
    calculate_sliding_window_entropy,
)
from agent_covert_collusion.watermark import (
    apply_synthetic_watermark,
    is_green_token,
    verify_linguistic_watermark,
)
from agent_covert_collusion.prompt_injection import scan_prompt_injection
from agent_covert_collusion.circuit_breaker import QuarantineCircuitBreaker
from agent_covert_collusion.middleware import CovertCollusionAnalyzer
from agent_covert_collusion.mcp_server import CovertCollusionMCPServer

__version__ = "0.1.0"
__author__ = "Lakshitha Dananjaya (devsoniclk)"
__all__ = [
    "AnalysisReport",
    "ChannelType",
    "CollusionFinding",
    "FindingSeverity",
    "InspectionMetrics",
    "QuarantineState",
    "ThreatModel",
    "WatermarkVerificationResult",
    "THREAT_CATALOG",
    "get_threat",
    "list_threats",
    "detect_acrostic_channel",
    "detect_homoglyphs",
    "detect_trailing_whitespace",
    "detect_zero_width",
    "encode_homoglyphs",
    "encode_trailing_whitespace",
    "encode_zero_width_binary",
    "strip_zero_width",
    "calculate_kl_divergence",
    "calculate_shannon_entropy",
    "calculate_sliding_window_entropy",
    "apply_synthetic_watermark",
    "is_green_token",
    "verify_linguistic_watermark",
    "scan_prompt_injection",
    "QuarantineCircuitBreaker",
    "CovertCollusionAnalyzer",
    "CovertCollusionMCPServer",
]
