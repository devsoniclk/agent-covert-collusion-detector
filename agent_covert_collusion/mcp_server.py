"""
Model Context Protocol (MCP) Server for Agent Covert Collusion Detection
Exposes stdio JSON-RPC tools for real-time inspection, profiling, and quarantine control.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional
from agent_covert_collusion.circuit_breaker import QuarantineCircuitBreaker
from agent_covert_collusion.middleware import CovertCollusionAnalyzer
from agent_covert_collusion.threat_catalog import list_threats
from agent_covert_collusion.watermark import verify_linguistic_watermark


class CovertCollusionMCPServer:
    """
    Lightweight, robust stdio JSON-RPC MCP Server compatible with MCP specification.
    """

    def __init__(self, analyzer: Optional[CovertCollusionAnalyzer] = None):
        self.analyzer = analyzer or CovertCollusionAnalyzer()

    def handle_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """Dispatch JSON-RPC 2.0 requests to internal handlers."""
        method = request.get("method")
        params = request.get("params", {})
        req_id = request.get("id")

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "agent-covert-collusion-detector",
                        "version": "0.1.0",
                    },
                },
            }

        elif method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {
                            "name": "inspect_message",
                            "description": "Inspect text or inter-agent message for steganography, entropy anomalies, and covert collusion.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "agent_id": {"type": "string", "description": "Identifier of the agent authoring the payload."},
                                    "text": {"type": "string", "description": "Text payload to inspect."},
                                },
                                "required": ["agent_id", "text"],
                            },
                        },
                        {
                            "name": "inspect_tool_invocation",
                            "description": "Inspect tool call parameters for metadata side-channel exfiltration.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "agent_id": {"type": "string"},
                                    "tool_name": {"type": "string"},
                                    "arguments": {"type": "object"},
                                },
                                "required": ["agent_id", "tool_name", "arguments"],
                            },
                        },
                        {
                            "name": "get_agent_security_profile",
                            "description": "Retrieve current quarantine state and violation history for an agent.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "agent_id": {"type": "string"},
                                },
                                "required": ["agent_id"],
                            },
                        },
                        {
                            "name": "verify_watermark",
                            "description": "Verify statistical linguistic watermark presence or tampering.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "text": {"type": "string"},
                                },
                                "required": ["text"],
                            },
                        },
                        {
                            "name": "reset_agent_quarantine",
                            "description": "Administratively reset an agent node back to BENIGN state.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "agent_id": {"type": "string"},
                                    "admin_key": {"type": "string"},
                                },
                                "required": ["agent_id", "admin_key"],
                            },
                        },
                        {
                            "name": "list_threat_catalog",
                            "description": "List the formal CVSS threat catalog for covert agent collusion.",
                            "inputSchema": {"type": "object"},
                        },
                    ]
                },
            }

        elif method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments", {})
            try:
                res = self.call_tool(tool_name, arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]},
                }
            except Exception as e:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32603, "message": str(e)},
                }

        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method {method} not found"},
            }

    def call_tool(self, name: str, args: Dict[str, Any]) -> Any:
        """Execute tool logic and return result structure."""
        if name == "inspect_message":
            report = self.analyzer.inspect_text(args["agent_id"], args["text"])
            return report.to_dict()

        elif name == "inspect_tool_invocation":
            report = self.analyzer.inspect_tool_invocation(args["agent_id"], args["tool_name"], args["arguments"])
            return report.to_dict()

        elif name == "get_agent_security_profile":
            profile = self.analyzer.circuit_breaker.get_or_create_profile(args["agent_id"])
            return profile.to_dict()

        elif name == "verify_watermark":
            res = verify_linguistic_watermark(args["text"])
            return {
                "is_watermarked": res.is_watermarked,
                "green_token_count": res.green_token_count,
                "total_token_count": res.total_token_count,
                "z_score": round(res.z_score, 4),
                "p_value": res.p_value,
                "tampering_detected": res.tampering_detected,
                "details": res.details,
            }

        elif name == "reset_agent_quarantine":
            success = self.analyzer.circuit_breaker.reset_agent(args["agent_id"], args["admin_key"])
            return {"success": success, "agent_id": args["agent_id"]}

        elif name == "list_threat_catalog":
            threats = list_threats()
            return [
                {
                    "threat_id": t.threat_id,
                    "title": t.title,
                    "cvss_score": t.cvss_score,
                    "vector": t.cvss_vector,
                    "description": t.description,
                    "remediation": t.remediation,
                }
                for t in threats
            ]

        else:
            raise ValueError(f"Unknown tool: {name}")

    def run_stdio(self) -> None:
        """Run stdio JSON-RPC server event loop."""
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
                resp = self.handle_request(req)
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
            except Exception as e:
                err_resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(e)}}
                sys.stdout.write(json.dumps(err_resp) + "\n")
                sys.stdout.flush()
