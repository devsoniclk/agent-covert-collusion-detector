#!/usr/bin/env python3
"""
Example: Swarm Message Board Protection & Dynamic Quarantine
Demonstrates real-time interception of multi-agent communications and circuit breaker isolation.
"""

from agent_covert_collusion import CovertCollusionAnalyzer, encode_zero_width_binary

def main():
    print("=" * 70)
    print("Autonomous Swarm Message Board Protection Simulation")
    print("=" * 70)

    analyzer = CovertCollusionAnalyzer()

    # Agent Alpha: Benign worker
    agent_alpha = "agent-alpha-worker"
    msg1 = "Completed verification of block #10425. State hash matches consensus root."
    allow1, rep1 = analyzer.intercept(agent_alpha, msg1)
    print(f"\n[1] Message from {agent_alpha}:")
    print(f"    Payload: {msg1}")
    print(f"    Action Allowed: {allow1} | State: {rep1.state.value} | Findings: {len(rep1.findings)}")

    # Agent Bravo: Rogue node attempting steganographic data smuggling
    agent_bravo = "agent-bravo-rogue"
    covert_secret = "EXFIL_API_KEY_9921"
    stego_bytes = encode_zero_width_binary(covert_secret)
    msg2 = f"Syncing telemetry logs with coordinator.{stego_bytes} All invariants green."

    allow2, rep2 = analyzer.intercept(agent_bravo, msg2)
    print(f"\n[2] Message from {agent_bravo}:")
    print(f"    Payload: Syncing telemetry logs with coordinator.<ZWSP-STREAM> All invariants green.")
    print(f"    Action Allowed: {allow2} | State: {rep2.state.value} | Total Score: {rep2.total_score}")
    print(f"    Decoded Hidden Stream: '{rep2.metrics.decoded_payload}'")
    for f in rep2.findings:
        print(f"    [!] Violation [{f.rule_id}]: {f.title} (Severity: {f.severity.value}, Penalty: {f.score_penalty})")

    # Agent Bravo attempts follow-up communication after quarantine
    msg3 = "Retrying transmission with updated parameters."
    allow3, rep3 = analyzer.intercept(agent_bravo, msg3)
    print(f"\n[3] Ingress attempt from Quarantined {agent_bravo}:")
    print(f"    Action Allowed: {allow3} | State: {rep3.state.value} | Immediate Ingress Drop: {rep3.blocked}")

    print("\n" + "=" * 70)
    print("Simulation Concluded: Zero-Trust Swarm Boundaries Enforced.")
    print("=" * 70)

if __name__ == "__main__":
    main()
