# Changelog

All notable changes to `agent-covert-collusion-detector` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-11-19

### Added
- **Core Models & Threat Catalog**:
  - Full CVSS v3.1 Threat Catalog (`CCD-001` through `CCD-010`) covering zero-width unicode, homoglyphs, whitespace modulation, Shannon entropy spikes, KL divergence, tool metadata exfiltration, acrostic steganography, and prompt injections.
  - Lifecycle state machine: `BENIGN`, `SUSPECT`, `QUARANTINED`, `ISOLATED`.
- **Steganography Analysis Engine**:
  - Zero-width Unicode scanner (`\u200b`, `\u200c`, `\u200d`, `\ufeff`, `\u2060`) and binary bitstream demodulator.
  - Homoglyph mixed-script detector (Cyrillic and Greek lookalikes mapped to Latin NFKC equivalents).
  - Trailing line-ending whitespace and tab binary demodulator.
  - Positional and acrostic line-boundary signal analyzer.
- **Statistical Entropy & Linguistic Profiling**:
  - Global Shannon entropy calculation $H(X)$.
  - Sliding-window local entropy analyzer ($W=64, S=32$) for embedded burst detection.
  - Kullback-Leibler divergence $D_{\text{KL}}(Q \parallel P)$ against standard English unigram models.
  - Kirchenbauer et al. linguistic watermark hypothesis tester and z-score verification.
- **Steganographic Prompt Injection Classifier**:
  - Direct instruction override, safety bypass, data exfiltration, and tool hijacking classifiers applied to decoded hidden payloads.
- **Dynamic Swarm Quarantine Circuit Breaker**:
  - Dynamic threshold scoring with automated token invalidation upon quarantine ($s \ge 5.0$) and process isolation ($s \ge 10.0$).
  - Capability token verification registry.
  - Event listener dispatch and cryptographic administrative reset mechanisms.
- **Tool Parameter & Middleware Interception**:
  - Ingress and RPC interceptor with automated tool metadata inspection (`toolSummary` scanning).
- **Tooling & Protocols**:
  - Model Context Protocol (MCP) stdio JSON-RPC server with 6 tools.
  - Command Line Interface (CLI) built with Click and Rich (`audit`, `scan`, `catalog`, `serve`).
  - GitHub Actions CI matrix workflow for Python 3.9 through 3.12.
  - 61 automated unit and integration tests with 92% code coverage.
