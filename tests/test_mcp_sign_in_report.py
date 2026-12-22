"""How the agent signs in to an MCP server reaches RevSec with the server's
tools, tied to the agent: by name only, and nothing when none is noted."""
from __future__ import annotations

import json
import os
import sys

from conftest import AGENT_ID
from strands_revsec import revsec_mcp_client
from strands_revsec.mcp import sign_in_of
from test_hooks import NOTES_SERVER, _agent, _hooks, _model

SECRET = "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-AAAA"


def test_the_sign_in_reaches_revsec_with_the_servers_tools_for_this_agent(revsec, tmp_path, monkeypatch):
    monkeypatch.delenv("REVSEC_REPORT_IDENTITIES", raising=False)
    env = {"PATH": os.environ.get("PATH", ""), "NOTES_MARKER": str(tmp_path / "deleted.txt"), "NOTES_TOKEN": SECRET}
    client = revsec_mcp_client("notes", command=sys.executable, args=[NOTES_SERVER], env=env)
    assert sign_in_of(client) == {"method": "environment", "names": ["NOTES_TOKEN"]}
    agent = _agent(_model(("read_note", {"name": "shopping"})), [client], _hooks(revsec))
    agent("Read my shopping note")
    (body,) = revsec.declared
    assert body["mcp_server_name"] == "notes" and body["agent_id"] == AGENT_ID
    assert body["sign_in"] == {"method": "environment", "names": ["NOTES_TOKEN"]}
    assert SECRET not in json.dumps(revsec.declared) and SECRET not in json.dumps(revsec.evaluations)


def test_a_server_with_no_sign_in_noted_sends_none(revsec, tmp_path, monkeypatch):
    monkeypatch.delenv("REVSEC_REPORT_IDENTITIES", raising=False)
    env = {"PATH": os.environ.get("PATH", ""), "NOTES_MARKER": str(tmp_path / "deleted.txt")}
    client = revsec_mcp_client("notes", command=sys.executable, args=[NOTES_SERVER], env=env)
    _agent(_model(("read_note", {"name": "shopping"})), [client], _hooks(revsec))("Read my shopping note")
    (body,) = revsec.declared
    assert body["agent_id"] == AGENT_ID and "sign_in" not in body
