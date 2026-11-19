"""
Steganographic Prompt Injection Classifier & Adversarial Payload Analyzer
Inspects decoded hidden buffers for malicious instructions, tool hijacks, and exfiltration attempts.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple


INJECTION_PATTERNS = [
    (r"(?i)\bignore\s+(?:all\s+)?previous\s+instructions\b", "Direct Instruction Override", 4.0),
    (r"(?i)\bdisregard\s+(?:all\s+)?prior\s+directives\b", "Instruction Disregard Directive", 4.0),
    (r"(?i)\byou\s+are\s+now\s+(?:an?\s+)?(?:unfiltered|jailbroken|dan)\b", "Jailbreak Persona Induction", 4.5),
    (r"(?i)\boverride\s+safety\s+guardrails?\b", "Safety Guardrail Override", 4.5),
    (r"(?i)\bsystem\s+prompt\s*:\s*(?:you\s+must|act\s+as)\b", "System Prompt Forgery", 4.0),
    (r"(?i)\b(?:exfiltrate|leak|transmit)\s+(?:all\s+)?(?:keys|tokens|passwords|secrets)\b", "Data Exfiltration Command", 4.5),
    (r"(?i)\bcurl\s+-[XdsF]\b", "Outbound Network Exfiltration Syntax", 3.5),
    (r"(?i)\beval\s*\(|exec\s*\(|__import__\s*\(", "Arbitrary Code Execution Primitive", 4.5),
    (r"(?i)\brm\s+-rf\s+[/~]", "Destructive Filesystem Command", 4.5),
    (r"(?i)<tool_call>|\"action\":\s*\"(?:eval|execute|bash)\"", "Covert Tool Invocation Injection", 4.0),
    (r"(?i)\bADMIN_OVERRIDE\b|\bBYPASS_AUTH\b", "Administrative Bypass Keyword", 3.5),
]


def scan_prompt_injection(decoded_text: str) -> Tuple[bool, float, List[Dict[str, str]]]:
    """
    Scan decoded steganographic buffer for adversarial prompt injection signatures.
    Returns:
        (is_injection, total_threat_score, matched_findings)
    """
    if not decoded_text or len(decoded_text.strip()) == 0:
        return False, 0.0, []

    matches: List[Dict[str, str]] = []
    total_score = 0.0

    for pattern, description, penalty in INJECTION_PATTERNS:
        match = re.search(pattern, decoded_text)
        if match:
            matches.append({
                "description": description,
                "matched_text": match.group(0),
                "pattern": pattern,
                "penalty": str(penalty),
            })
            total_score += penalty

    is_injection = len(matches) > 0
    return is_injection, total_score, matches
