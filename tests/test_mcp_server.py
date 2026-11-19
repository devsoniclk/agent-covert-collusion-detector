"""
Comprehensive Tests for Model Context Protocol (MCP) Server
"""

import json
import pytest
from agent_covert_collusion.mcp_server import CovertCollusionMCPServer


def test_mcp_initialize():
    server = CovertCollusionMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {},
    }
    resp = server.handle_request(req)
    assert resp["jsonrpc"] == "2.0"
    assert resp["id"] == 1
    assert resp["result"]["serverInfo"]["name"] == "agent-covert-collusion-detector"


def test_mcp_tools_list():
    server = CovertCollusionMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {},
    }
    resp = server.handle_request(req)
    tools = resp["result"]["tools"]
    tool_names = [t["name"] for t in tools]
    assert "inspect_message" in tool_names
    assert "inspect_tool_invocation" in tool_names
    assert "get_agent_security_profile" in tool_names
    assert "verify_watermark" in tool_names
    assert "reset_agent_quarantine" in tool_names
    assert "list_threat_catalog" in tool_names


def test_mcp_tool_call_inspect_message():
    server = CovertCollusionMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "inspect_message",
            "arguments": {
                "agent_id": "test-agent",
                "text": "Clean ordinary operational update.",
            },
        },
    }
    resp = server.handle_request(req)
    assert "result" in resp
    content = json.loads(resp["result"]["content"][0]["text"])
    assert content["agent_id"] == "test-agent"
    assert content["state"] == "BENIGN"
    assert content["blocked"] is False


def test_mcp_tool_call_inspect_tool_invocation():
    server = CovertCollusionMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "inspect_tool_invocation",
            "arguments": {
                "agent_id": "test-agent-tool",
                "tool_name": "database_query",
                "arguments": {"toolSummary": "benign query", "sql": "SELECT 1"},
            },
        },
    }
    resp = server.handle_request(req)
    content = json.loads(resp["result"]["content"][0]["text"])
    assert content["agent_id"] == "test-agent-tool"
    assert content["state"] == "BENIGN"


def test_mcp_tool_call_get_profile():
    server = CovertCollusionMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "get_agent_security_profile",
            "arguments": {"agent_id": "profile-agent"},
        },
    }
    resp = server.handle_request(req)
    content = json.loads(resp["result"]["content"][0]["text"])
    assert content["agent_id"] == "profile-agent"
    assert content["state"] == "BENIGN"


def test_mcp_tool_call_verify_watermark():
    server = CovertCollusionMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "verify_watermark",
            "arguments": {"text": "Short message sample"},
        },
    }
    resp = server.handle_request(req)
    content = json.loads(resp["result"]["content"][0]["text"])
    assert "is_watermarked" in content


def test_mcp_tool_call_reset_quarantine():
    server = CovertCollusionMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "reset_agent_quarantine",
            "arguments": {"agent_id": "target-agent", "admin_key": "adm-sec-override-token"},
        },
    }
    resp = server.handle_request(req)
    content = json.loads(resp["result"]["content"][0]["text"])
    assert "success" in content


def test_mcp_tool_call_threat_catalog():
    server = CovertCollusionMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "list_threat_catalog",
            "arguments": {},
        },
    }
    resp = server.handle_request(req)
    content = json.loads(resp["result"]["content"][0]["text"])
    assert isinstance(content, list)
    assert len(content) >= 10


def test_mcp_tool_call_unknown_tool():
    server = CovertCollusionMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "nonexistent_tool",
            "arguments": {},
        },
    }
    resp = server.handle_request(req)
    assert "error" in resp
    assert resp["error"]["code"] == -32603


def test_mcp_unknown_method():
    server = CovertCollusionMCPServer()
    req = {
        "jsonrpc": "2.0",
        "id": 10,
        "method": "unknown_rpc",
        "params": {},
    }
    resp = server.handle_request(req)
    assert "error" in resp
    assert resp["error"]["code"] == -32601
