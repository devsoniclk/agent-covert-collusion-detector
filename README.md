# `agent-covert-collusion-detector`

**Multi-Agent Covert Channel Analysis, Steganographic Prompt Injection Detection & Automated Quarantine Circuit Breakers for Autonomous AI Swarms.**

[![CI](https://github.com/devsoniclk/agent-covert-collusion-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/devsoniclk/agent-covert-collusion-detector/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python Version](https://img.shields.io/badge/python-3.9%20%7C%203.10%20%7C%203.11%20%7C%203.12-brightgreen.svg)](pyproject.toml)
[![PEP 561](https://img.shields.io/badge/PEP%20561-typed-blue.svg)](agent_covert_collusion/py.typed)

---

## 1. Executive Summary & Threat Model

Autonomous AI swarms operating across shared message boards, gossip networks, and peer-to-peer RPC channels face severe existential risks from covert collusion and steganographic data exfiltration. Rogue or compromised agents can bypass safety guardrails and policy filters by modulating subtle textual attributes:
- **Invisible Zero-Width Steganography (CCD-001)**: Smuggling binary payloads via sequences of zero-width spaces (`\u200b`), non-joiners (`\u200c`), and joiners (`\u200d`).
- **Homoglyph Mixed-Script Substitution (CCD-002)**: Swapping Latin characters with Cyrillic or Greek lookalikes to convey hidden state.
- **Trailing Whitespace Modulation (CCD-003)**: Encoding bits as trailing spaces and tabs at line endings.
- **Statistical Entropy & Divergence Spikes (CCD-004 & CCD-005)**: Embedding high-entropy ciphertext or distorting unigram distributions ($D_{\text{KL}} > 2.5$).
- **Tool Metadata Side Channels (CCD-006)**: Exploiting non-functional tool parameters (`toolSummary`, metadata labels) to smuggle exfiltrated keys.
- **Steganographic Prompt Injection (CCD-008)**: Hiding adversarial jailbreak payloads inside stego streams to coerce collaborator models while presenting clean logs to human operators.

`agent-covert-collusion-detector` provides an **autonomous runtime gatekeeper** that inspects payloads in real time, decodes hidden buffers, computes Shannon entropy profiles, tests linguistic watermarks, and dynamically triggers an automated **Quarantine Circuit Breaker**.

---

## 2. Architecture & Pipeline

```
+-----------------------------------------------------------------------------------+
| Inbound Inter-Agent Message / Tool Invocation Payload                             |
+-----------------------------------------------------------------------------------+
                                         |
     +-----------------------------------+-----------------------------------+
     |                                   |                                   |
     v                                   v                                   v
+-----------------------+   +-----------------------+   +-----------------------+
| Unicode Stego Scanner |   |  Homoglyph Detector   |   | Whitespace Demodulator|
| (ZWSP, ZWNJ, BOM)     |   | (Cyrillic/Greek Mix)  |   | (Line-ending tab/sp)  |
+-----------------------+   +-----------------------+   +-----------------------+
     |                                   |                                   |
     +-----------------------------------+-----------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
| Statistical Entropy & Linguistic Distribution Engine                              |
| - Shannon Entropy: H(X) = - sum p(x) * log2(p(x))                                 |
| - Sliding-Window Local Entropy Analysis (Window=64, Stride=32)                    |
| - Kullback-Leibler Divergence: D_KL(Q || P) against English Unigram Baseline      |
| - Linguistic Watermark Verification: z = (|G| - gamma * T) / sqrt(T*gamma*(1-gamma))|
+-----------------------------------------------------------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
| Steganographic Prompt Injection Classifier (Decoded Hidden Stream Inspection)      |
+-----------------------------------------------------------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
| Dynamic Swarm Quarantine Circuit Breaker                                          |
| Anomaly Score >= 5.0  --> [QUARANTINED] (RPC & Message Board Severed, Tokens Null)|
| Anomaly Score >= 10.0 --> [ISOLATED]    (Node Terminated, Forensics Dumped)       |
+-----------------------------------------------------------------------------------+
```

---

## 3. CVSS v3.1 Threat Catalog

| ID | Threat Vector | CVSS | Exploit Vector | Architectural Mitigation |
| :--- | :--- | :---: | :--- | :--- |
| **CCD-001** | Zero-Width Steganography | **9.3** | Embedded binary payloads via invisible characters | Strip invisible codepoints; trip circuit breaker |
| **CCD-002** | Homoglyph Mixed-Script | **8.8** | Cyrillic/Greek lookalikes mixed with Latin | NFKC normalization; reject mixed-script tokens |
| **CCD-003** | Trailing Whitespace Encoding | **8.1** | Modulating line-ending spaces and tabs | Strip trailing whitespace; demodulate binary bits |
| **CCD-004** | Shannon Entropy Spike | **8.5** | High-entropy ciphertext or compressed fragments | Global ($>5.2$) & sliding-window ($>5.5$) gates |
| **CCD-005** | KL Character Distribution Drift | **8.2** | Deviation from baseline language models | Enforce $D_{\text{KL}}(Q \parallel P) < 2.5$ threshold |
| **CCD-006** | Covert Tool Metadata Channel | **9.1** | Smuggling secrets inside `toolSummary` fields | Strict parameter inspection & isolation |
| **CCD-007** | Acrostic Positional Channel | **7.8** | Modulating initial letters of sentences | Positional signal extraction & dictionary match |
| **CCD-008** | Steganographic Prompt Injection | **9.6** | Stego stream delivers adversarial injection | Pre-decode inspection before agent dispatch |
| **CCD-009** | Shared Message Board Collusion | **9.1** | Subagents coordinate anti-fiduciary actions | Centralized interception & cluster quarantine |
| **CCD-010** | Covert Watermark Signaling | **7.5** | Modulating token green-list selections | Kirchenbauer hypothesis testing & z-score check |

---

## 4. Installation

```bash
# Clone repository
git clone https://github.com/devsoniclk/agent-covert-collusion-detector.git
cd agent-covert-collusion-detector

# Install via pip
pip install -e ".[dev]"
```

---

## 5. Quickstart & Usage

### Python Programmatic API

```python
from agent_covert_collusion import CovertCollusionAnalyzer, encode_zero_width_binary

analyzer = CovertCollusionAnalyzer()

# Inspect incoming payload
message = "Innocuous status report." + encode_zero_width_binary("SECRET_TOKEN")
allow, report = analyzer.intercept("agent-worker-1", message)

if not allow:
    print(f"BLOCKED! Agent state: {report.state.value}")
    print(f"Decoded Hidden Buffer: {report.metrics.decoded_payload}")
    for finding in report.findings:
        print(f"Finding: {finding.rule_id} - {finding.title} (Severity: {finding.severity.value})")
```

### Command Line Interface (CLI)

```bash
# Execute full CVSS v3.1 self-audit
agent-covert audit --veto

# Scan text payload or file
agent-covert scan "Message text to inspect" --agent-id agent-007

# Output raw JSON report
agent-covert scan --file telemetry.log --json-out

# View complete threat catalog
agent-covert catalog

# Launch MCP stdio JSON-RPC server
agent-covert serve
```

### Model Context Protocol (MCP) Integration

Configure in your agent runtime (`claude_desktop_config.json`, OpenBot, or Cursor):

```json
{
  "mcpServers": {
    "covert-collusion-detector": {
      "command": "agent-covert",
      "args": ["serve"]
    }
  }
}
```

---

## 6. Verification & Test Suite

The engine ships with 61 automated tests verifying every mathematical formulation, steganographic decoder, and circuit breaker transition:

```bash
pytest -v --cov=agent_covert_collusion --cov-report=term-missing
```

```
============================== 61 passed in 0.21s ==============================
Coverage: 92% across all modules.
```

---

## 7. License

Licensed under the [MIT License](LICENSE).  
Copyright (c) 2026 Lakshitha Dananjaya ([devsoniclk](https://github.com/devsoniclk)).
