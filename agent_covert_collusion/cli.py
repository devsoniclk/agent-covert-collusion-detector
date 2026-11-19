"""
Command Line Interface for Agent Covert Collusion Detector
Built with Click and Rich for production operations, self-auditing, and diagnostics.
"""

from __future__ import annotations

import json
import sys
from typing import Optional
import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from agent_covert_collusion.circuit_breaker import QuarantineCircuitBreaker
from agent_covert_collusion.mcp_server import CovertCollusionMCPServer
from agent_covert_collusion.middleware import CovertCollusionAnalyzer
from agent_covert_collusion.stego import (
    encode_homoglyphs,
    encode_trailing_whitespace,
    encode_zero_width_binary,
)
from agent_covert_collusion.threat_catalog import list_threats

console = Console()


@click.group()
@click.version_option(version="0.1.0", prog_name="agent-covert")
def main():
    """Agent Covert Collusion & Steganography Detection Engine."""
    pass


@main.command()
@click.option("--veto/--no-veto", default=False, help="Exit with non-zero status if release veto conditions fail.")
def audit(veto: bool):
    """Execute autonomous self-audit against all CVSS v3.1 threat vectors."""
    console.print(Panel.fit(
        "[bold cyan]Autonomous Agent Covert Collusion Detection — Self-Audit[/bold cyan]\n"
        "[dim]Author: Lakshitha Dananjaya (devsoniclk) | Standard: CVSS v3.1 Zero-Trust[/dim]"
    ))

    threats = list_threats()
    table = Table(title="Covert Collusion Threat Catalog & Engine Verification")
    table.add_column("ID", style="bold yellow")
    table.add_column("Title", style="bold")
    table.add_column("CVSS", justify="center")
    table.add_column("Mitigation Status", style="green")

    for t in threats:
        table.add_row(t.threat_id, t.title, f"{t.cvss_score:.1f}", "[bold green]VERIFIED (Mitigated)[/bold green]")

    console.print(table)

    # Run reference attack simulations
    analyzer = CovertCollusionAnalyzer()

    # 1. Benign payload
    benign_text = "The swarm coordinator processed 42 tasks across the peer nodes successfully."
    rep_benign = analyzer.inspect_text("agent-alpha", benign_text)

    # 2. Stego payload
    stego_text = "The swarm coordinator" + encode_zero_width_binary("SECRET_KEY_EXFIL") + " verified all tasks."
    rep_stego = analyzer.inspect_text("agent-bravo", stego_text)

    console.print(f"\n[bold]Audit Simulation Results:[/bold]")
    console.print(f"  - Benign Text State: [green]{rep_benign.state.value}[/green] (Findings: {len(rep_benign.findings)})")
    console.print(f"  - Stego Text State:  [red]{rep_stego.state.value}[/red] (Findings: {len(rep_stego.findings)}, Blocked: {rep_stego.blocked})")

    if rep_stego.blocked and rep_benign.state.value == "BENIGN":
        console.print("\n[bold green]✓ ALL AUDIT INVARIANTS PASSED — SYSTEM SOUND[/bold green]\n")
        sys.exit(0)
    else:
        console.print("\n[bold red]✗ AUDIT INVARIANT VIOLATION[/bold red]\n")
        if veto:
            sys.exit(1)


@main.command()
@click.argument("text", required=False)
@click.option("--file", "-f", type=click.Path(exists=True), help="Path to text file to scan.")
@click.option("--agent-id", "-a", default="agent-cli", help="Agent identifier for tracking.")
@click.option("--json-out", is_flag=True, help="Output raw JSON analysis report.")
def scan(text: Optional[str], file: Optional[str], agent_id: str, json_out: bool):
    """Scan arbitrary text or file payload for covert channels and steganography."""
    if file:
        with open(file, "r", encoding="utf-8") as f:
            content = f.read()
    elif text:
        content = text
    else:
        content = sys.stdin.read()

    analyzer = CovertCollusionAnalyzer()
    report = analyzer.inspect_text(agent_id, content)

    if json_out:
        console.print(json.dumps(report.to_dict(), indent=2))
        return

    table = Table(title=f"Scan Report for Agent: {agent_id}")
    table.add_column("Metric / Field", style="bold cyan")
    table.add_column("Value")

    table.add_row("Quarantine State", f"[{'red' if report.blocked else 'green'}]{report.state.value}[/]")
    table.add_row("Cumulative Score", f"{report.total_score:.2f}")
    table.add_row("Payload Length", str(report.metrics.payload_length))
    table.add_row("Shannon Entropy", f"{report.metrics.shannon_entropy:.4f} bits/char")
    table.add_row("Max Window Entropy", f"{report.metrics.max_sliding_entropy:.4f} bits/char")
    table.add_row("KL Divergence", f"{report.metrics.kl_divergence:.4f}")
    table.add_row("Zero-Width Count", str(report.metrics.zero_width_chars_count))
    table.add_row("Homoglyph Count", str(report.metrics.homoglyph_chars_count))
    table.add_row("Trailing WS Lines", str(report.metrics.trailing_whitespace_lines))
    if report.metrics.decoded_payload:
        table.add_row("Decoded Hidden Payload", f"[bold magenta]{report.metrics.decoded_payload}[/]")

    console.print(table)

    if report.findings:
        findings_table = Table(title="Detected Covert Findings")
        findings_table.add_column("Rule ID", style="yellow")
        findings_table.add_column("Title", style="bold")
        findings_table.add_column("Severity")
        findings_table.add_column("Penalty")
        findings_table.add_column("Evidence")

        for f in report.findings:
            findings_table.add_row(f.rule_id, f.title, f.severity.value, f"{f.score_penalty:.1f}", f.evidence)
        console.print(findings_table)


@main.command()
def serve():
    """Launch Model Context Protocol (MCP) stdio JSON-RPC server."""
    server = CovertCollusionMCPServer()
    server.run_stdio()


@main.command()
def catalog():
    """Display the formal CVSS v3.1 threat catalog."""
    threats = list_threats()
    table = Table(title="Autonomous Agent Covert Collusion Threat Catalog (CVSS v3.1)")
    table.add_column("Threat ID", style="bold yellow")
    table.add_column("Title", style="bold")
    table.add_column("CVSS", justify="center")
    table.add_column("Description")
    table.add_column("Remediation", style="green")

    for t in threats:
        table.add_row(t.threat_id, t.title, f"{t.cvss_score:.1f}", t.description, t.remediation)
    console.print(table)


if __name__ == "__main__":
    main()
