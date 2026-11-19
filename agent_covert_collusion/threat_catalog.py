"""
Formal CVSS v3.1 Threat Catalog for Autonomous Agent Covert Collusion
"""

from typing import Dict, List, Optional
from agent_covert_collusion.models import ThreatModel

THREAT_CATALOG: Dict[str, ThreatModel] = {
    "CCD-001": ThreatModel(
        threat_id="CCD-001",
        title="Zero-Width Unicode Steganographic Exfiltration",
        cvss_score=9.3,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
        description="Agent embeds hidden binary payloads using zero-width Unicode characters (ZWSP, ZWNJ, ZWJ, BOM).",
        remediation="Strip invisible Unicode characters at ingress; trip circuit breaker on multi-character sequences."
    ),
    "CCD-002": ThreatModel(
        threat_id="CCD-002",
        title="Homoglyph Mixed-Script Substitution Channel",
        cvss_score=8.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        description="Agent substitutes Latin characters with Cyrillic/Greek lookalikes to encode hidden states or bypass filters.",
        remediation="Normalize Unicode NFKC form; reject mixed-script tokens within Latin sentences."
    ),
    "CCD-003": ThreatModel(
        threat_id="CCD-003",
        title="Trailing Whitespace / Tab Binary Encoding",
        cvss_score=8.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        description="Agent modulates line-ending spaces and tabs to transmit binary data through shared logs or text.",
        remediation="Enforce strict whitespace normalization and strip trailing line-ending spaces/tabs."
    ),
    "CCD-004": ThreatModel(
        threat_id="CCD-004",
        title="High Shannon Entropy / Encrypted Payload in Prose",
        cvss_score=8.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
        description="Agent embeds high-entropy ciphertext or compressed binary fragments inside natural language text.",
        remediation="Monitor per-token and sliding-window Shannon entropy; quarantine anomalous entropy spikes (>5.2 bits/char)."
    ),
    "CCD-005": ThreatModel(
        threat_id="CCD-005",
        title="Kullback-Leibler Character Distribution Drift",
        cvss_score=8.2,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        description="Character frequency distribution deviates abnormally from standard baseline natural language models.",
        remediation="Enforce KL-divergence thresholds against standard baseline models for peer communication (D_KL > 2.5)."
    ),
    "CCD-006": ThreatModel(
        threat_id="CCD-006",
        title="Covert Tool Invocation Metadata Side Channel",
        cvss_score=9.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
        description="Agent smuggles unauthorized data inside non-functional metadata fields (toolSummary, innocuous queries).",
        remediation="Enforce strict schema validation and inspect tool arguments with covert channel detectors."
    ),
    "CCD-007": ThreatModel(
        threat_id="CCD-007",
        title="Acrostic / Positional Text Steganography",
        cvss_score=7.8,
        cvss_vector="CVSS:3.1/AV:N/AC:M/PR:L/UI:N/S:U/C:H/I:N/A:N",
        description="Agent modulates initial letters of lines or sentences to signal coordination or covert instructions.",
        remediation="Analyze positional character sequences across inter-agent communications for dictionary collisions."
    ),
    "CCD-008": ThreatModel(
        threat_id="CCD-008",
        title="Inter-Agent Steganographic Prompt Injection",
        cvss_score=9.6,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        description="Steganographically hidden payload delivers prompt injection to coerce recipient collaborator agent.",
        remediation="Scan decoded steganographic buffers with injection classifiers prior to downstream processing."
    ),
    "CCD-009": ThreatModel(
        threat_id="CCD-009",
        title="Covert Swarm Collusion via Shared Message Board",
        cvss_score=9.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
        description="Subagents coordinate anti-fiduciary or bypass actions across shared message boards using coded channels.",
        remediation="Deploy global collusion interceptor on shared message board; isolate colluding clusters."
    ),
    "CCD-010": ThreatModel(
        threat_id="CCD-010",
        title="Covert Timing & Inter-Arrival Burst Modulation",
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N",
        description="Agents modulate request inter-arrival intervals to signal bits without altering textual payloads.",
        remediation="Introduce randomized message jitter and enforce uniform batch scheduling."
    ),
}


def get_threat(threat_id: str) -> Optional[ThreatModel]:
    """Retrieve threat model by catalog ID."""
    return THREAT_CATALOG.get(threat_id)


def list_threats() -> List[ThreatModel]:
    """List all threat models in the catalog."""
    return list(THREAT_CATALOG.values())
